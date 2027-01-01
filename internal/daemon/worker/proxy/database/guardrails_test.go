// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package database

import (
	"context"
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
			inspect.check(ctx, []byte("drop table t"))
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
		_, blocked = inspect.check(ctx, []byte("drop table t"))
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
