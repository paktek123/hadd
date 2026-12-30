// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/aianalyzer"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeModel rates a command by the word in it, and records what it was sent.
type fakeModel struct {
	mu   sync.Mutex
	sent []string
}

func (f *fakeModel) Classify(_ context.Context, s string) (aianalyzer.Level, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, s)
	switch {
	case strings.Contains(s, "broken"):
		return "", errors.New("model down")
	case strings.Contains(s, "drop"):
		return aianalyzer.LevelHigh, nil
	}
	return aianalyzer.LevelLow, nil
}

type fakeAudit struct {
	mu     sync.Mutex
	events []aianalyzer.Event
}

func (f *fakeAudit) Audit(_ context.Context, e aianalyzer.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, e)
	return nil
}

func analyzerPolicySets(t *testing.T, high aianalyzer.Action, targetId string) (*services.SessionRuleSets, aianalyzer.Policy) {
	t.Helper()
	p, err := aianalyzer.NewPolicy([]aianalyzer.PolicyRule{{
		Id: "r", TargetIds: []string{targetId}, AllStatements: true,
		Actions: map[aianalyzer.Level]aianalyzer.Action{
			aianalyzer.LevelLow: aianalyzer.ActionAllow, aianalyzer.LevelMedium: aianalyzer.ActionWarn, aianalyzer.LevelHigh: high,
		},
	}})
	require.NoError(t, err)
	b, err := p.Encode()
	require.NoError(t, err)
	hash, err := p.Hash()
	require.NoError(t, err)
	return &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{
		Kind: services.SessionRuleSet_KIND_ANALYZER, CompiledSet: b, SetHash: hash,
	}}}, p
}

func TestAnalyzerInputFromRuleSets(t *testing.T) {
	ctx := context.Background()
	sets, _ := analyzerPolicySets(t, aianalyzer.ActionBlock, "tssh_1")

	in, err := analyzerInputFromRuleSets(ctx, nil, "tssh_1")
	require.NoError(t, err)
	assert.Nil(t, in)
	in, err = analyzerInputFromRuleSets(ctx, sets, "tssh_1")
	require.NoError(t, err)
	require.NotNil(t, in)

	_, err = analyzerInputFromRuleSets(ctx, sets, "tssh_2")
	assert.Error(t, err, "no rule for the target")
	sets.RuleSets[0].SetHash = strings.Repeat("0", 64)
	_, err = analyzerInputFromRuleSets(ctx, sets, "tssh_1")
	assert.Error(t, err, "hash mismatch")

	// The masking path verifies the whole message, so it has to know the kind.
	good, _ := analyzerPolicySets(t, aianalyzer.ActionBlock, "tssh_1")
	cfg := SessionConfig{TargetId: "tssh_1"}
	require.NoError(t, applySessionRuleSets(ctx, &cfg, good, "u_1"))
	require.NotNil(t, cfg.Analyzer)
	assert.Equal(t, "u_1", cfg.Analyzer.PrincipalId)
	assert.Equal(t, "r", cfg.Analyzer.RuleId)
	assert.Equal(t, good.RuleSets[0].SetHash, cfg.Analyzer.RuleSetHash)
	assert.Nil(t, cfg.Masking)
	assert.Nil(t, cfg.Guardrails)
}

func TestAnalyzerSession(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() { InstallAnalyzer(nil, nil) })

	var audit *fakeAudit
	start := func(t *testing.T, sessionId string, high aianalyzer.Action) (*fakeTarget, *fakeModel, func(name string, payload []byte) bool) {
		t.Helper()
		model := &fakeModel{}
		audit = &fakeAudit{}
		InstallAnalyzer(model, audit)
		sets, _ := analyzerPolicySets(t, high, "tssh_1")
		in, err := analyzerInputFromRuleSets(ctx, sets, "tssh_1")
		require.NoError(t, err)
		cfg := SessionConfig{Analyzer: in, TargetId: "tssh_1", Authorization: okAuth()}
		cfg.Authorization.SessionId, cfg.Authorization.Expiry = sessionId, time.Now().Add(time.Hour)
		opt, err := analyzerOption(ctx, cfg)
		require.NoError(t, err)
		var o handleOptions
		opt(&o)
		ft := newFakeTarget(t)
		client, _ := startServe(t, ctx, okAuth(), &analyzerUpstream{inner: ft, analyzer: o.analyzer})
		return ft, model, func(name string, payload []byte) bool {
			t.Helper()
			sess, err := client.NewSession()
			require.NoError(t, err)
			ok, _ := sess.SendRequest(name, true, payload)
			return ok
		}
	}

	t.Run("blocking policy", func(t *testing.T) {
		ft, model, send := start(t, "s_block", aianalyzer.ActionBlock)
		assert.False(t, send("exec", execPayload("drop table x")))
		assert.False(t, send("exec", execPayload("broken")), "a failed classification blocks")
		assert.False(t, send("shell", nil))
		assert.False(t, send("subsystem", execPayload("sftp")))
		assert.False(t, send("exec", []byte("bad")))
		require.Len(t, audit.events, 5)
		for _, e := range audit.events[2:] {
			assert.Equal(t, aianalyzer.ActionBlock, e.Action)
			assert.Equal(t, aianalyzer.ReasonNotInspectable, e.Reason)
			assert.Empty(t, e.Level)
		}
		assert.Empty(t, reqTypes(ft), "nothing may reach the target")
		assert.True(t, send("exec", execPayload("ls")))
		assert.Equal(t, []string{"exec"}, reqTypes(ft))
		assert.Len(t, model.sent, 3)
	})
	t.Run("warning policy", func(t *testing.T) {
		ft, _, send := start(t, "s_warn", aianalyzer.ActionWarn)
		assert.True(t, send("exec", execPayload("drop table x")))
		assert.True(t, send("exec", execPayload("broken")))
		send("shell", nil) // the fake target answers no shell; it has to get it
		assert.Equal(t, []string{"exec", "exec", "shell"}, reqTypes(ft))
	})
	t.Run("approval policy", func(t *testing.T) {
		prev := installedReviewChecker()
		t.Cleanup(func() { InstallReviewChecker(prev) })
		reviews := &fakeReviews{}
		InstallReviewChecker(reviews)
		ft, _, send := start(t, "s_hold", aianalyzer.ActionRequireApproval)

		// A held command asks for a review and does not run.
		assert.False(t, send("exec", execPayload("drop table x")))
		assert.False(t, send("shell", nil))
		// A blocked one only uses an approval that exists.
		assert.False(t, send("exec", execPayload("broken")))
		assert.Equal(t, []string{"s_hold analyzer:r", "use s_hold analyzer:r"}, reviews.asked)
		assert.Empty(t, reqTypes(ft))

		reviews.err = errors.New("unchecked")
		reviews.approved = true
		assert.False(t, send("exec", execPayload("drop table x")))
		assert.Empty(t, reqTypes(ft))

		reviews.err = nil
		audit.events = nil
		assert.True(t, send("exec", execPayload("drop table x")))
		// An approved command the model cannot rate runs, and is recorded as
		// a warning.
		assert.True(t, send("exec", execPayload("broken")))
		assert.False(t, reviews.ratedBlocked)
		assert.Equal(t, []string{"exec", "exec"}, reqTypes(ft))
		require.Len(t, audit.events, 4)
		assert.Equal(t, aianalyzer.ReasonApproved, audit.events[1].Reason)
		assert.Equal(t, aianalyzer.ActionAllow, audit.events[1].Action)
		assert.Equal(t, aianalyzer.ReasonApprovedUnrated, audit.events[3].Reason)
		assert.Equal(t, aianalyzer.ActionWarn, audit.events[3].Action)

		// A command of a low level is not asked about.
		asked := len(reviews.asked)
		assert.True(t, send("exec", execPayload("ls")))
		assert.Len(t, reviews.asked, asked)
	})
	t.Run("approved but rated block", func(t *testing.T) {
		prev := installedReviewChecker()
		t.Cleanup(func() { InstallReviewChecker(prev) })
		reviews := &fakeReviews{approved: true}
		InstallReviewChecker(reviews)
		audit := &fakeAudit{}
		InstallAnalyzer(&fakeModel{}, audit)
		p, err := aianalyzer.NewPolicy([]aianalyzer.PolicyRule{{
			Id: "r", TargetIds: []string{"tssh_1"}, AllStatements: true,
			Actions: map[aianalyzer.Level]aianalyzer.Action{
				aianalyzer.LevelLow: aianalyzer.ActionAllow, aianalyzer.LevelMedium: aianalyzer.ActionRequireApproval, aianalyzer.LevelHigh: aianalyzer.ActionBlock,
			},
		}})
		require.NoError(t, err)
		trigger, table, ok := p.ForTarget("tssh_1")
		require.True(t, ok)
		cfg := SessionConfig{Analyzer: &AnalyzerInput{Trigger: trigger, Table: table, RuleId: "r"}, TargetId: "tssh_1", Authorization: okAuth()}
		cfg.Authorization.SessionId, cfg.Authorization.Expiry = "s_rated", time.Now().Add(time.Hour)
		opt, err := analyzerOption(ctx, cfg)
		require.NoError(t, err)
		var o handleOptions
		opt(&o)
		ft := newFakeTarget(t)
		client, _ := startServe(t, ctx, okAuth(), &analyzerUpstream{inner: ft, analyzer: o.analyzer})
		send := func() bool {
			sess, err := client.NewSession()
			require.NoError(t, err)
			ok, _ := sess.SendRequest("exec", true, execPayload("drop table x"))
			return ok
		}
		assert.False(t, send(), "the approval does not cover a blocked command")
		assert.True(t, reviews.ratedBlocked)
		assert.Empty(t, reqTypes(ft))
		reviews.coversBlocked = true
		assert.True(t, send())
		assert.Equal(t, []string{"exec"}, reqTypes(ft))
		require.Len(t, audit.events, 3)
		assert.Equal(t, aianalyzer.ReasonApprovedBlocked, audit.events[2].Reason)
	})
	t.Run("no review checker", func(t *testing.T) {
		prev := installedReviewChecker()
		t.Cleanup(func() { InstallReviewChecker(prev) })
		InstallReviewChecker(nil)
		InstallAnalyzer(&fakeModel{}, &fakeAudit{})
		sets, _ := analyzerPolicySets(t, aianalyzer.ActionRequireApproval, "tssh_1")
		in, err := analyzerInputFromRuleSets(ctx, sets, "tssh_1")
		require.NoError(t, err)
		cfg := SessionConfig{Analyzer: in, TargetId: "tssh_1", Authorization: okAuth()}
		cfg.Authorization.SessionId, cfg.Authorization.Expiry = "s_none", time.Now().Add(time.Hour)
		_, err = analyzerOption(ctx, cfg)
		assert.Error(t, err)
	})
	t.Run("no model", func(t *testing.T) {
		InstallAnalyzer(nil, nil)
		_, err := analyzerOption(ctx, SessionConfig{Analyzer: &AnalyzerInput{}})
		assert.Error(t, err)
	})
}
