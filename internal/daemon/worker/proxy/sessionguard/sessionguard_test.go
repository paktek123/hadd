// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionguard

import (
	"context"
	"testing"

	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ruleSet(t *testing.T, rules ...guardrails.Rule) *services.SessionRuleSet {
	t.Helper()
	b, err := guardrails.EncodeRules(rules)
	require.NoError(t, err)
	decoded, err := guardrails.DecodeRules(b, guardrails.Limits{})
	require.NoError(t, err)
	return &services.SessionRuleSet{Kind: services.SessionRuleSet_KIND_GUARDRAILS, CompiledSet: b, SetHash: guardrails.HashRules(decoded)}
}

func rule(id, pattern string, action guardrails.Action, message string) guardrails.Rule {
	return guardrails.Rule{
		ID: id, Name: id, Enabled: true, Action: action, Message: message,
		Match:     guardrails.Match{Kind: guardrails.MatchRegexp, Pattern: pattern},
		Selectors: guardrails.Selectors{TargetIDs: []string{"tpg_1234567890"}},
	}
}

func TestGuard(t *testing.T) {
	ctx := context.Background()
	set := ruleSet(t,
		rule("no-drop", "drop", guardrails.ActionDeny, "Do not drop."),
		rule("reviewed", "delete", guardrails.ActionRequireReview, ""),
	)
	InstallEmitter(nil)
	_, err := FromRuleSet(ctx, set, "tpg_1234567890", "u_1234567890")
	require.Error(t, err, "nothing to audit with")

	events := &guardrails.RecordingEmitter{}
	InstallEmitter(events)
	defer InstallEmitter(nil)
	_, err = FromRuleSet(ctx, set, "tpg_1234567890", "")
	require.Error(t, err, "no principal")
	_, err = FromRuleSet(ctx, set, "tpg_other00000", "u_1234567890")
	require.Error(t, err, "no rule applies")
	tampered := ruleSet(t, rule("no-drop", "drop", guardrails.ActionDeny, ""))
	tampered.SetHash = set.SetHash
	_, err = FromRuleSet(ctx, tampered, "tpg_1234567890", "u_1234567890")
	require.Error(t, err, "hash mismatch")

	g, err := FromRuleSet(ctx, set, "tpg_1234567890", "u_1234567890")
	require.NoError(t, err)
	assert.Equal(t, Result{}, g.Check(ctx, "s_1234567890", []byte("select 1"), true))
	res := g.Check(ctx, "s_1234567890", []byte("drop table CANARY"), true)
	assert.Equal(t, Result{Blocked: true, Refusal: "Do not drop.", RuleId: "no-drop"}, res)
	// Without a review checker nothing can approve: the session ends.
	res = g.Check(ctx, "s_1234567890", []byte("delete from CANARY"), true)
	assert.True(t, res.Blocked)
	assert.True(t, res.EndSession)
	assert.Equal(t, "reviewed", res.RuleId)
	res = g.Check(ctx, "s_1234567890", []byte("delete from CANARY"), false)
	assert.Equal(t, Result{Blocked: true, Refusal: unreviewable, RuleId: "reviewed"}, res)
	g.Uninspected(ctx, "s_1234567890")
	g.Terminated(ctx, "s_1234567890", 5)

	got := events.Events()
	require.Len(t, got, 4)
	assert.Equal(t, "no-drop", got[0].RuleId)
	// An unapprovable statement is not said to be denied by the rule.
	assert.Empty(t, got[1].RuleId)
	assert.Equal(t, guardrails.EventBlocked, got[2].Type)
	assert.Empty(t, got[2].RuleId)
	assert.Equal(t, guardrails.EventSessionTerminated, got[3].Type)
}
