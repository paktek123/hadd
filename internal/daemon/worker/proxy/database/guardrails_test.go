// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package database

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/dbinput"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/sessionguard"
	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func guardrailSets(t *testing.T) proxy.Option {
	t.Helper()
	b, err := guardrails.EncodeRules([]guardrails.Rule{{
		ID: "no-drop", Name: "no-drop", Enabled: true, Action: guardrails.ActionDeny,
		Match:     guardrails.Match{Kind: guardrails.MatchRegexp, Pattern: "drop"},
		Selectors: guardrails.Selectors{AllTargets: true},
	}})
	require.NoError(t, err)
	rules, err := guardrails.DecodeRules(b, guardrails.Limits{})
	require.NoError(t, err)
	return proxy.WithSessionRuleSets(&services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{
		Kind: services.SessionRuleSet_KIND_GUARDRAILS, CompiledSet: b, SetHash: guardrails.HashRules(rules),
	}}})
}

func TestHandler_Guardrails(t *testing.T) {
	events := &guardrails.RecordingEmitter{}
	sessionguard.InstallEmitter(events)
	t.Cleanup(func() { sessionguard.InstallEmitter(nil) })
	opts := []proxy.Option{guardrailSets(t), proxy.WithSessionPrincipalId("u_1234567890")}
	start := func(ctx context.Context, h *Handlers, pd *proxy.ProxyDialer, handler proxy.Handler, protocol string) (proxy.ProxyConnFn, error) {
		client, worker := net.Pipe()
		t.Cleanup(func() { _ = client.Close() })
		return handler(ctx, ctx, decrypt, worker, pd, connId, sessionInput(t, "s_1234567890", protocol), nil, opts...)
	}

	// Blocks must be on record, whatever the operator allows.
	ctx, _ := testContext(t, false)
	pd, dials := testDialer(t)
	h := New(Config{AllowUnaudited: true})
	_, err := start(ctx, h, pd, h.Postgres(), "postgres")
	assert.Error(t, err)
	assert.Zero(t, *dials)

	ctx, dir := testContext(t, true)
	// The mongodb relay inspects no statements.
	_, err = start(ctx, h, pd, h.MongoDB(), "mongodb")
	assert.Error(t, err)
	assert.Zero(t, *dials)

	// The session ends at the limit of blocked statements, over all its
	// connections.
	var uninspected bool
	h.postgres = func(ctx context.Context, client net.Conn, _ *dbinput.Input, inspect inspection, _ func(context.Context) (net.Conn, error), _ func(context.Context, queryaudit.Record) error) error {
		defer client.Close()
		if inspect.check == nil || inspect.uninspected == nil {
			return errRefused
		}
		if uninspected {
			inspect.uninspected(ctx)
		} else {
			inspect.check(ctx, []byte("drop table t"), false)
		}
		return nil
	}
	for i := range guardrails.DefaultBlocksBeforeTerminate {
		uninspected = i == 0
		fn, err := start(ctx, h, pd, h.Postgres(), "postgres")
		require.NoError(t, err)
		fn()
	}
	_, err = start(ctx, h, pd, h.Postgres(), "postgres")
	assert.ErrorIs(t, err, errSessionOver)
	// Each refused statement is on record, without its text.
	log, err := os.ReadFile(filepath.Join(dir, "events.log"))
	require.NoError(t, err)
	assert.Contains(t, string(log), `"rule_id":"no-drop"`)
	assert.Equal(t, guardrails.DefaultBlocksBeforeTerminate, strings.Count(string(log), `"outcome":"refused"`))
	assert.NotContains(t, string(log), "drop table")
	got := events.Events()
	require.Len(t, got, guardrails.DefaultBlocksBeforeTerminate+1)
	assert.Equal(t, guardrails.EventSessionTerminated, got[len(got)-1].Type)
}

// The mssql handler gives its relay the rules and records a refused statement.
func TestHandler_GuardrailsMssql(t *testing.T) {
	sessionguard.InstallEmitter(&guardrails.RecordingEmitter{})
	t.Cleanup(func() { sessionguard.InstallEmitter(nil) })
	ctx, dir := testContext(t, true)
	pd, _ := testDialer(t)
	h := New(Config{})
	var blocked bool
	h.mssql = func(ctx context.Context, client net.Conn, _ *dbinput.Input, inspect inspection, _ func(context.Context) (net.Conn, error), _ func(context.Context, queryaudit.Record) error) error {
		defer client.Close()
		if inspect.check == nil {
			return errRefused
		}
		_, blocked = inspect.check(ctx, []byte("drop table t"), true)
		return nil
	}
	client, worker := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	fn, err := h.MSSQL()(ctx, ctx, decrypt, worker, pd, connId, sessionInput(t, "s_1234567890", "mssql"), nil,
		guardrailSets(t), proxy.WithSessionPrincipalId("u_1234567890"))
	require.NoError(t, err)
	fn()
	assert.True(t, blocked)
	log, err := os.ReadFile(filepath.Join(dir, "events.log"))
	require.NoError(t, err)
	assert.Contains(t, string(log), `"rule_id":"no-drop"`)
	assert.NotContains(t, string(log), "drop table")
}

// reviews answers review checks and keeps what it was asked.
type reviews struct {
	approved bool
	err      error
	asked    []string
}

func (r *reviews) CheckReview(_ context.Context, _, _ string, statement []byte) (bool, error) {
	r.asked = append(r.asked, string(statement))
	return r.approved, r.err
}

func TestHandler_GuardrailReviews(t *testing.T) {
	events := &guardrails.RecordingEmitter{}
	sessionguard.InstallEmitter(events)
	asked := &reviews{}
	t.Cleanup(func() {
		sessionguard.InstallEmitter(nil)
		sessionguard.InstallReviewChecker(nil)
	})
	b, err := guardrails.EncodeRules([]guardrails.Rule{{
		ID: "ask-delete", Name: "ask-delete", Enabled: true, Action: guardrails.ActionRequireReview,
		Match:     guardrails.Match{Kind: guardrails.MatchRegexp, Pattern: "delete"},
		Selectors: guardrails.Selectors{AllTargets: true},
	}})
	require.NoError(t, err)
	rules, err := guardrails.DecodeRules(b, guardrails.Limits{})
	require.NoError(t, err)
	opts := []proxy.Option{
		proxy.WithSessionPrincipalId("u_1234567890"),
		proxy.WithSessionRuleSets(&services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{
			Kind: services.SessionRuleSet_KIND_GUARDRAILS, CompiledSet: b, SetHash: guardrails.HashRules(rules),
		}}}),
	}
	ctx, dir := testContext(t, true)
	h := New(Config{})
	// run sends one statement on a new connection of the session.
	run := func(sessionId, statement string, prepared bool) (refusal string, blocked bool, err error) {
		h.postgres = func(ctx context.Context, client net.Conn, _ *dbinput.Input, inspect inspection, _ func(context.Context) (net.Conn, error), _ func(context.Context, queryaudit.Record) error) error {
			defer client.Close()
			refusal, blocked = inspect.check(ctx, []byte(statement), prepared)
			return nil
		}
		client, worker := net.Pipe()
		t.Cleanup(func() { _ = client.Close() })
		pd, _ := testDialer(t)
		fn, err := h.Postgres()(ctx, ctx, decrypt, worker, pd, connId, sessionInput(t, sessionId, "postgres"), nil, opts...)
		if err != nil {
			return "", false, err
		}
		fn()
		return refusal, blocked, nil
	}

	// Without a checker the statement is refused and the session ends.
	_, blocked, err := run("s_1111111111", "delete from t", false)
	require.NoError(t, err)
	assert.True(t, blocked)
	_, _, err = run("s_1111111111", "select 1", false)
	assert.ErrorIs(t, err, errSessionOver)

	sessionguard.InstallReviewChecker(asked)
	// Waiting for an approval: refused, and not counted towards the limit.
	for range guardrails.DefaultBlocksBeforeTerminate + 1 {
		refusal, blocked, err := run("s_2222222222", "delete from secretvalue", false)
		require.NoError(t, err)
		assert.True(t, blocked)
		assert.NotContains(t, refusal, "secretvalue")
	}
	asked.approved = true
	_, blocked, err = run("s_2222222222", "delete from secretvalue", false)
	require.NoError(t, err)
	assert.False(t, blocked)
	assert.Equal(t, "delete from secretvalue", asked.asked[len(asked.asked)-1])

	// What an approval of the text cannot cover is never asked about.
	n := len(asked.asked)
	for i, c := range []struct {
		statement string
		prepared  bool
	}{
		{"delete from t", true},
		{"delete from t where id = $1", false},
		{"PREPARE p AS delete from t", false},
		{"delete from t -- " + strings.Repeat("a", guardrails.MaxCommandLen), false},
	} {
		_, blocked, err := run(fmt.Sprintf("s_333333333%d", i), c.statement, c.prepared)
		require.NoError(t, err)
		assert.True(t, blocked, "case %d", i)
	}
	assert.Len(t, asked.asked, n)

	// A check that fails ends the session.
	asked.err = errors.New("unreachable")
	_, blocked, err = run("s_4444444444", "delete from t", false)
	require.NoError(t, err)
	assert.True(t, blocked)
	_, _, err = run("s_4444444444", "select 1", false)
	assert.ErrorIs(t, err, errSessionOver)

	log, err := os.ReadFile(filepath.Join(dir, "events.log"))
	require.NoError(t, err)
	assert.NotContains(t, string(log), "secretvalue")
}
