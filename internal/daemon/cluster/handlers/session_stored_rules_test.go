// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"testing"

	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeStoredRules struct {
	rules []guardrails.Rule
	err   error
}

func (f fakeStoredRules) ListForProject(_ context.Context, projectId string) ([]guardrails.Rule, []string, error) {
	return f.rules, []string{projectId, "o_1234567890", "global"}, f.err
}

func storedRule(id string, sel guardrails.Selectors) guardrails.Rule {
	return guardrails.Rule{
		ID: id, ScopeID: "p_1234567890", Enabled: true, Action: guardrails.ActionDeny, Selectors: sel,
		Match: guardrails.Match{Kind: guardrails.MatchPrefix, Pattern: "CANARY-PATTERN"},
	}
}

const (
	storedTarget  = "tssh_1234567890"
	storedProject = "p_1234567890"
	storedUser    = "u_1234567890"
)

func decodedIds(t *testing.T, sets *services.SessionRuleSets) []string {
	t.Helper()
	require.Len(t, sets.GetRuleSets(), 1)
	set := sets.GetRuleSets()[0]
	require.Equal(t, services.SessionRuleSet_KIND_GUARDRAILS, set.GetKind())
	rules, err := guardrails.DecodeRules(set.GetCompiledSet(), guardrails.Limits{})
	require.NoError(t, err)
	assert.Equal(t, guardrails.HashRules(rules), set.GetSetHash())
	var ids []string
	for _, r := range rules {
		ids = append(ids, r.ID)
		assert.Equal(t, guardrails.Selectors{AllTargets: true}, normalized(r.Selectors))
	}
	return ids
}

// normalized drops the empty lists a decoded selector holds.
func normalized(s guardrails.Selectors) guardrails.Selectors {
	if len(s.TargetIDs)+len(s.ScopeIDs)+len(s.RoleIDs)+len(s.PrincipalIDs) == 0 {
		return guardrails.Selectors{AllTargets: s.AllTargets}
	}
	return s
}

func TestAddStoredRules(t *testing.T) {
	ctx := context.Background()
	add := func(sets *services.SessionRuleSets, src fakeStoredRules) (*services.SessionRuleSets, error) {
		ws := &workerServiceServer{}
		ws.SetStoredRuleSource(src)
		return ws.addStoredRules(ctx, sets, storedTarget, storedProject, storedUser)
	}

	t.Run("selection", func(t *testing.T) {
		disabled := storedRule("gr_disabled", guardrails.Selectors{AllTargets: true})
		disabled.Enabled = false
		got, err := add(nil, fakeStoredRules{rules: []guardrails.Rule{
			storedRule("gr_all", guardrails.Selectors{AllTargets: true}),
			storedRule("gr_target", guardrails.Selectors{TargetIDs: []string{storedTarget}}),
			storedRule("gr_org", guardrails.Selectors{ScopeIDs: []string{"o_1234567890"}}),
			storedRule("gr_user", guardrails.Selectors{PrincipalIDs: []string{storedUser}}),
			storedRule("gr_other", guardrails.Selectors{TargetIDs: []string{"tssh_0000000000"}}),
			storedRule("gr_nothing", guardrails.Selectors{}),
			disabled,
		}})
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"gr_all", "gr_target", "gr_org", "gr_user"}, decodedIds(t, got))
	})

	t.Run("nothing applies", func(t *testing.T) {
		got, err := add(nil, fakeStoredRules{})
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("added to the configured rules", func(t *testing.T) {
		configured, err := guardrails.EncodeRules([]guardrails.Rule{storedRule("configured", guardrails.Selectors{AllTargets: true})})
		require.NoError(t, err)
		sets := &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{
			Kind: services.SessionRuleSet_KIND_GUARDRAILS, CompiledSet: configured,
		}}}
		src := fakeStoredRules{rules: []guardrails.Rule{storedRule("gr_all", guardrails.Selectors{AllTargets: true})}}
		got, err := add(sets, src)
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"configured", "gr_all"}, decodedIds(t, got))
		assert.Equal(t, configured, sets.GetRuleSets()[0].GetCompiledSet())

		// A stored rule cannot replace a configured one.
		src.rules[0].ID = "configured"
		_, err = add(sets, src)
		assert.Error(t, err)
	})

	t.Run("fails closed", func(t *testing.T) {
		invalid := storedRule("gr_invalid", guardrails.Selectors{AllTargets: true})
		invalid.Match = guardrails.Match{Kind: guardrails.MatchRegexp, Pattern: "CANARY-PATTERN("}
		for name, src := range map[string]fakeStoredRules{
			"unreadable":    {err: errors.New("CANARY-PATTERN")},
			"role selector": {rules: []guardrails.Rule{storedRule("gr_role", guardrails.Selectors{RoleIDs: []string{"r_1234567890"}})}},
			"invalid rule":  {rules: []guardrails.Rule{invalid}},
		} {
			got, err := add(nil, src)
			require.Error(t, err, name)
			assert.Nil(t, got, name)
			assert.NotContains(t, err.Error(), "CANARY", name)
		}
	})
}

func TestRequireStoredRuleSupport(t *testing.T) {
	ctx := context.Background()
	ws := &workerServiceServer{}
	require := func(supported bool) error {
		return ws.requireStoredRuleSupport(ctx, storedTarget, storedProject, storedUser, supported, false, false)
	}
	assert.NoError(t, require(false), "no store")
	ws.SetStoredRuleSource(fakeStoredRules{})
	assert.NoError(t, require(false), "no rules")
	ws.SetStoredRuleSource(fakeStoredRules{rules: []guardrails.Rule{storedRule("gr_all", guardrails.Selectors{AllTargets: true})}})
	assert.Error(t, require(false))
	assert.NoError(t, require(true))
}

// A database target needs a worker that says it inspects statements.
func TestRequireStoredRuleSupport_Database(t *testing.T) {
	ctx := context.Background()
	ws := &workerServiceServer{}
	ws.SetStoredRuleSource(fakeStoredRules{rules: []guardrails.Rule{storedRule("gr_all", guardrails.Selectors{AllTargets: true})}})
	for _, id := range []string{"tpg_1234567890", "tmy_1234567890", "tms_1234567890"} {
		assert.Error(t, ws.requireStoredRuleSupport(ctx, id, storedProject, storedUser, true, false, false), id)
		assert.Error(t, ws.requireStoredRuleSupport(ctx, id, storedProject, storedUser, false, true, true), id)
		assert.NoError(t, ws.requireStoredRuleSupport(ctx, id, storedProject, storedUser, true, true, true), id)
	}
}

// A require_review rule on a postgres or mysql target needs a worker that says
// it holds statements for review.
func TestRequireStoredRuleSupport_DatabaseReview(t *testing.T) {
	ctx := context.Background()
	ws := &workerServiceServer{}
	review := storedRule("gr_review", guardrails.Selectors{AllTargets: true})
	review.Action = guardrails.ActionRequireReview
	ws.SetStoredRuleSource(fakeStoredRules{rules: []guardrails.Rule{review}})
	for _, id := range []string{"tpg_1234567890", "tmy_1234567890"} {
		err := ws.requireStoredRuleSupport(ctx, id, storedProject, storedUser, true, true, false)
		assert.ErrorContains(t, err, "cannot hold database statements for review", id)
		assert.NoError(t, ws.requireStoredRuleSupport(ctx, id, storedProject, storedUser, true, true, true), id)
	}
	// The other relays and ssh do not depend on the review capability.
	for _, id := range []string{"tms_1234567890", storedTarget} {
		assert.NoError(t, ws.requireStoredRuleSupport(ctx, id, storedProject, storedUser, true, true, false), id)
	}
}

func TestReviewRuleMayApply(t *testing.T) {
	rule := func(a guardrails.Action, sel guardrails.Selectors) []guardrails.Rule {
		r := storedRule("gr_1", sel)
		r.Action = a
		return []guardrails.Rule{r}
	}
	const target = "tpg_1234567890"
	review := guardrails.ActionRequireReview
	assert.True(t, reviewRuleMayApply(rule(review, guardrails.Selectors{AllTargets: true}), target))
	assert.True(t, reviewRuleMayApply(rule(review, guardrails.Selectors{TargetIDs: []string{target}}), target))
	assert.True(t, reviewRuleMayApply(rule(review, guardrails.Selectors{ScopeIDs: []string{"p_1234567890"}}), target))
	assert.False(t, reviewRuleMayApply(rule(review, guardrails.Selectors{TargetIDs: []string{"tpg_0000000000"}}), target))
	assert.False(t, reviewRuleMayApply(rule(guardrails.ActionDeny, guardrails.Selectors{AllTargets: true}), target))
}
