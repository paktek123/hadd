// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"testing"

	"github.com/paktek123/hadd/internal/aianalyzer"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeStoredAnalyzerRules struct {
	rules []aianalyzer.PolicyRule
	err   error
}

func (f fakeStoredAnalyzerRules) ListForTarget(context.Context, string, string) ([]aianalyzer.PolicyRule, error) {
	return f.rules, f.err
}

func analyzerRule(id string, medium aianalyzer.Action, triggers ...string) aianalyzer.PolicyRule {
	return aianalyzer.PolicyRule{
		Id: id, TargetIds: []string{storedTarget}, Triggers: triggers,
		Actions: map[aianalyzer.Level]aianalyzer.Action{
			aianalyzer.LevelLow:    aianalyzer.ActionAllow,
			aianalyzer.LevelMedium: medium,
			aianalyzer.LevelHigh:   aianalyzer.ActionBlock,
		},
	}
}

func analyzerSet(t *testing.T, rules ...aianalyzer.PolicyRule) *services.SessionRuleSet {
	t.Helper()
	p, err := aianalyzer.NewPolicy(rules)
	require.NoError(t, err)
	b, err := p.Encode()
	require.NoError(t, err)
	h, err := p.Hash()
	require.NoError(t, err)
	return &services.SessionRuleSet{Kind: services.SessionRuleSet_KIND_ANALYZER, CompiledSet: b, SetHash: h}
}

func analyzerServer(src fakeStoredAnalyzerRules, allowed, enforceable bool) *workerServiceServer {
	ws := &workerServiceServer{}
	ws.SetStoredAnalyzerRuleSource(src, allowed)
	ws.analyzerEnforceableFn = func(context.Context, string) bool { return enforceable }
	return ws
}

func TestAddStoredAnalyzerRules(t *testing.T) {
	ctx := context.Background()
	stored := analyzerRule("alr_1", aianalyzer.ActionBlock, "mkfs")
	decoded := func(t *testing.T, set *services.SessionRuleSet) aianalyzer.PolicyRule {
		t.Helper()
		p, err := aianalyzer.DecodePolicy(set.GetCompiledSet())
		require.NoError(t, err)
		h, err := p.Hash()
		require.NoError(t, err)
		assert.Equal(t, h, set.GetSetHash())
		r, ok := p.RuleForTarget(storedTarget)
		require.True(t, ok)
		return r
	}

	t.Run("no stored rules leave the sets alone", func(t *testing.T) {
		sets := &services.SessionRuleSets{}
		for _, allowed := range []bool{true, false} {
			got, err := analyzerServer(fakeStoredAnalyzerRules{}, allowed, false).addStoredAnalyzerRules(ctx, sets, storedTarget, storedProject)
			require.NoError(t, err)
			assert.Same(t, sets, got)
		}
	})

	t.Run("stored rule alone", func(t *testing.T) {
		got, err := analyzerServer(fakeStoredAnalyzerRules{rules: []aianalyzer.PolicyRule{stored}}, true, true).
			addStoredAnalyzerRules(ctx, nil, storedTarget, storedProject)
		require.NoError(t, err)
		require.Len(t, got.GetRuleSets(), 1)
		r := decoded(t, got.GetRuleSets()[0])
		assert.Equal(t, "alr_1", r.Id)
		assert.Equal(t, []string{storedTarget}, r.TargetIds)
	})

	t.Run("combined with the configured rule", func(t *testing.T) {
		masking := &services.SessionRuleSet{Kind: services.SessionRuleSet_KIND_MASKING, SetHash: "kept"}
		configured := analyzerSet(t, analyzerRule("configured", aianalyzer.ActionWarn, "rm"))
		sets := &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{masking, configured}}
		got, err := analyzerServer(fakeStoredAnalyzerRules{rules: []aianalyzer.PolicyRule{stored}}, true, true).
			addStoredAnalyzerRules(ctx, sets, storedTarget, storedProject)
		require.NoError(t, err)
		require.Len(t, got.GetRuleSets(), 2)
		assert.Same(t, masking, got.GetRuleSets()[0])
		r := decoded(t, got.GetRuleSets()[1])
		assert.Equal(t, "configured", r.Id)
		assert.Equal(t, []string{"mkfs", "rm"}, r.Triggers)
		assert.Equal(t, aianalyzer.ActionBlock, r.Actions[aianalyzer.LevelMedium])
		assert.Same(t, configured, sets.GetRuleSets()[1], "the given sets are not changed")
	})

	for name, tc := range map[string]struct {
		src                  fakeStoredAnalyzerRules
		allowed, enforceable bool
		sets                 *services.SessionRuleSets
	}{
		"rules can not be read":   {src: fakeStoredAnalyzerRules{err: errors.New("CANARY")}, allowed: true, enforceable: true},
		"the setting is off":      {src: fakeStoredAnalyzerRules{rules: []aianalyzer.PolicyRule{stored}}, enforceable: true},
		"target without analyzer": {src: fakeStoredAnalyzerRules{rules: []aianalyzer.PolicyRule{stored}}, allowed: true},
		"invalid stored rule": {
			src: fakeStoredAnalyzerRules{rules: []aianalyzer.PolicyRule{analyzerRule("alr_1", "deny", "CANARY")}}, allowed: true, enforceable: true,
		},
		"configured set does not decode": {
			src: fakeStoredAnalyzerRules{rules: []aianalyzer.PolicyRule{stored}}, allowed: true, enforceable: true,
			sets: &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{Kind: services.SessionRuleSet_KIND_ANALYZER, CompiledSet: []byte("CANARY")}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			ws := analyzerServer(tc.src, tc.allowed, tc.enforceable)
			got, err := ws.addStoredAnalyzerRules(ctx, tc.sets, storedTarget, storedProject)
			require.Error(t, err)
			assert.Nil(t, got)
			assert.NotContains(t, err.Error(), "CANARY")
		})
	}
}

func TestRequireStoredAnalyzerRuleSupport(t *testing.T) {
	ctx := context.Background()
	with := fakeStoredAnalyzerRules{rules: []aianalyzer.PolicyRule{analyzerRule("alr_1", aianalyzer.ActionBlock, "rm")}}
	ws := analyzerServer(with, true, true)
	require.NoError(t, ws.requireStoredAnalyzerRuleSupport(ctx, storedTarget, storedProject, true, true))
	for _, c := range [][2]bool{{false, true}, {true, false}, {false, false}} {
		assert.Error(t, ws.requireStoredAnalyzerRuleSupport(ctx, storedTarget, storedProject, c[0], c[1]), "%v", c)
	}
	// Off: refused from any worker.
	assert.Error(t, analyzerServer(with, false, true).requireStoredAnalyzerRuleSupport(ctx, storedTarget, storedProject, true, true))
	// Nothing stored: no requirement.
	require.NoError(t, analyzerServer(fakeStoredAnalyzerRules{}, false, false).requireStoredAnalyzerRuleSupport(ctx, storedTarget, storedProject, false, false))
}

func TestAnalyzerEnforceable(t *testing.T) {
	// Without a target repository, and for a target that is not ssh, no.
	ws := &workerServiceServer{}
	for _, id := range []string{storedTarget, "ttcp_1234567890", ""} {
		assert.False(t, ws.analyzerEnforceable(context.Background(), id), id)
	}
}
