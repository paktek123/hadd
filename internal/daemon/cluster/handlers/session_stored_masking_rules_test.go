// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"fmt"
	"testing"

	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/masking"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeStoredMaskingRules struct {
	rules []masking.Rule
	err   error
}

func (f fakeStoredMaskingRules) ListForProject(_ context.Context, projectId string) ([]masking.Rule, []string, error) {
	return f.rules, []string{projectId, "o_1234567890", "global"}, f.err
}

func storedMaskingRule(id string, sel masking.Selectors) masking.Rule {
	return masking.Rule{ID: id, ScopeID: storedProject, Enabled: true, Detector: masking.KindRegex, Regex: "CANARY-PATTERN", AppliesTo: sel}
}

func maskingSet(t *testing.T, rules ...masking.Rule) *services.SessionRuleSet {
	t.Helper()
	b, err := masking.EncodeRules(rules)
	require.NoError(t, err)
	return &services.SessionRuleSet{Kind: services.SessionRuleSet_KIND_MASKING, CompiledSet: b, SetHash: masking.HashRules(rules)}
}

func decodedMaskingRules(t *testing.T, set *services.SessionRuleSet) map[string]bool {
	t.Helper()
	require.Equal(t, services.SessionRuleSet_KIND_MASKING, set.GetKind())
	rules, err := masking.DecodeRules(set.GetCompiledSet(), masking.Limits{})
	require.NoError(t, err)
	assert.Equal(t, masking.HashRules(rules), set.GetSetHash())
	ids := map[string]bool{}
	for _, r := range rules {
		ids[r.ID] = r.AppliesTo.AllTargets
	}
	return ids
}

func TestAddStoredMaskingRules(t *testing.T) {
	ctx := context.Background()
	add := func(sets *services.SessionRuleSets, src fakeStoredMaskingRules) (*services.SessionRuleSets, error) {
		ws := &workerServiceServer{}
		ws.SetStoredMaskingRuleSource(src)
		return ws.addStoredMaskingRules(ctx, sets, storedTarget, storedProject, storedUser)
	}
	all := masking.Selectors{AllTargets: true}

	t.Run("no store", func(t *testing.T) {
		got, err := (&workerServiceServer{}).addStoredMaskingRules(ctx, nil, storedTarget, storedProject, storedUser)
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("selection", func(t *testing.T) {
		disabled := storedMaskingRule("mr_disabled", all)
		disabled.Enabled = false
		got, err := add(nil, fakeStoredMaskingRules{rules: []masking.Rule{
			storedMaskingRule("mr_all", all),
			storedMaskingRule("mr_target", masking.Selectors{TargetIDs: []string{storedTarget}}),
			storedMaskingRule("mr_user", masking.Selectors{PrincipalIDs: []string{storedUser}}),
			storedMaskingRule("mr_scope", masking.Selectors{ScopeIDs: []string{"o_1234567890"}}),
			storedMaskingRule("mr_elsewhere", masking.Selectors{TargetIDs: []string{"tssh_other"}}),
			storedMaskingRule("mr_empty", masking.Selectors{}),
			disabled,
		}})
		require.NoError(t, err)
		require.Len(t, got.GetRuleSets(), 1)
		assert.Equal(t, map[string]bool{"mr_all": true, "mr_target": true, "mr_user": true, "mr_scope": true},
			decodedMaskingRules(t, got.GetRuleSets()[0]))
	})

	t.Run("configured rules stay", func(t *testing.T) {
		configured := masking.Rule{ID: "configured", Enabled: true, Detector: masking.KindEmail, AppliesTo: masking.Selectors{TargetIDs: []string{storedTarget}}}
		guard := &services.SessionRuleSet{Kind: services.SessionRuleSet_KIND_GUARDRAILS}
		sets := &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{guard, maskingSet(t, configured)}}
		before := sets.GetRuleSets()[1].GetCompiledSet()
		src := fakeStoredMaskingRules{rules: []masking.Rule{storedMaskingRule("mr_all", all)}}

		got, err := add(sets, src)
		require.NoError(t, err)
		require.Len(t, got.GetRuleSets(), 2)
		assert.Same(t, guard, got.GetRuleSets()[0])
		assert.Equal(t, map[string]bool{"configured": false, "mr_all": true}, decodedMaskingRules(t, got.GetRuleSets()[1]))
		assert.Equal(t, before, sets.GetRuleSets()[1].GetCompiledSet())

		// A stored rule cannot replace a configured one.
		src.rules[0].ID = "configured"
		_, err = add(sets, src)
		assert.Error(t, err)
	})

	t.Run("fails closed", func(t *testing.T) {
		invalid := storedMaskingRule("mr_invalid", all)
		invalid.Regex = "CANARY-PATTERN("
		placeholder := storedMaskingRule("mr_placeholder", all)
		placeholder.Replacement = "$0"
		var many []masking.Rule
		for i := range masking.DefaultMaxRules + 1 {
			many = append(many, storedMaskingRule(fmt.Sprintf("mr_%d", i), all))
		}
		for name, src := range map[string]fakeStoredMaskingRules{
			"unreadable":    {err: errors.New("CANARY-PATTERN")},
			"role selector": {rules: []masking.Rule{storedMaskingRule("mr_role", masking.Selectors{RoleIDs: []string{"r_1234567890"}})}},
			"invalid regex": {rules: []masking.Rule{invalid}},
			"placeholder":   {rules: []masking.Rule{placeholder}},
			"too many":      {rules: many},
		} {
			got, err := add(nil, src)
			require.Error(t, err, name)
			assert.Nil(t, got, name)
			assert.NotContains(t, err.Error(), "CANARY", name)
		}
	})
}

func TestRequireStoredMaskingRuleSupport(t *testing.T) {
	ctx := context.Background()
	ws := &workerServiceServer{}
	check := func(supported bool) error {
		return ws.requireStoredMaskingRuleSupport(ctx, storedTarget, storedProject, storedUser, supported)
	}
	assert.NoError(t, check(false), "no store")
	ws.SetStoredMaskingRuleSource(fakeStoredMaskingRules{})
	assert.NoError(t, check(false), "no rules")
	ws.SetStoredMaskingRuleSource(fakeStoredMaskingRules{rules: []masking.Rule{storedMaskingRule("mr_all", masking.Selectors{AllTargets: true})}})
	assert.Error(t, check(false))
	assert.NoError(t, check(true))
}
