// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aianalyzer

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func policyRule(id string, targets ...string) PolicyRule {
	return PolicyRule{
		Id:        id,
		TargetIds: targets,
		Triggers:  []string{"Drop", "delete"},
		Actions:   map[Level]Action{LevelLow: ActionAllow, LevelMedium: ActionWarn, LevelHigh: ActionBlock},
	}
}

func TestNewPolicyRefusesInvalidRules(t *testing.T) {
	with := func(f func(*PolicyRule)) []PolicyRule {
		r := policyRule("a", "ttcp_1")
		f(&r)
		return []PolicyRule{r}
	}
	all := policyRule("b")
	all.AllTargets = true
	for name, rules := range map[string][]PolicyRule{
		"none":                nil,
		"no id":               with(func(r *PolicyRule) { r.Id = "" }),
		"duplicate id":        {policyRule("a", "ttcp_1"), policyRule("a", "ttcp_2")},
		"no targets":          with(func(r *PolicyRule) { r.TargetIds = nil }),
		"empty target":        with(func(r *PolicyRule) { r.TargetIds = []string{""} }),
		"both target forms":   with(func(r *PolicyRule) { r.AllTargets = true }),
		"overlapping target":  {policyRule("a", "ttcp_1"), policyRule("b", "ttcp_1")},
		"all and another":     {policyRule("a", "ttcp_1"), all},
		"no triggers":         with(func(r *PolicyRule) { r.Triggers = nil }),
		"both trigger forms":  with(func(r *PolicyRule) { r.AllStatements = true }),
		"trigger not a word":  with(func(r *PolicyRule) { r.Triggers = []string{"drop table"} }),
		"trigger too long":    with(func(r *PolicyRule) { r.Triggers = []string{strings.Repeat("a", MaxTriggerLength+1)} }),
		"missing level":       with(func(r *PolicyRule) { delete(r.Actions, LevelHigh) }),
		"unknown action":      with(func(r *PolicyRule) { r.Actions[LevelHigh] = "deny" }),
		"too many rules":      make([]PolicyRule, MaxPolicyRules+1),
		"too many target ids": with(func(r *PolicyRule) { r.TargetIds = make([]string, MaxRuleTargets+1) }),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewPolicy(rules)
			assert.ErrorIs(t, err, ErrInvalidPolicy)
		})
	}

	t.Run("require approval", func(t *testing.T) {
		_, err := NewPolicy(with(func(r *PolicyRule) { r.Actions[LevelHigh] = ActionRequireApproval }))
		assert.NoError(t, err)
		long := strings.Repeat("a", policyIdMaxLength)
		_, err = NewPolicy(with(func(r *PolicyRule) { r.Id = long }))
		assert.NoError(t, err)
		_, err = NewPolicy(with(func(r *PolicyRule) { r.Id, r.Actions[LevelHigh] = long, ActionRequireApproval }))
		assert.ErrorIs(t, err, ErrInvalidPolicy, "the id of its reviews would not fit")
	})
}

func TestPolicyEncoding(t *testing.T) {
	p, err := NewPolicy([]PolicyRule{policyRule("b", "ttcp_2"), policyRule("a", "ttcp_3", "ttcp_1")})
	require.NoError(t, err)
	q, err := NewPolicy([]PolicyRule{policyRule("a", "ttcp_1", "ttcp_3", "ttcp_1"), policyRule("b", "ttcp_2")})
	require.NoError(t, err)

	b, err := p.Encode()
	require.NoError(t, err)
	qb, err := q.Encode()
	require.NoError(t, err)
	assert.Equal(t, string(b), string(qb))

	decoded, err := DecodePolicy(b)
	require.NoError(t, err)
	want, err := p.Hash()
	require.NoError(t, err)
	got, err := decoded.Hash()
	require.NoError(t, err)
	assert.Equal(t, want, got)

	s := string(b)
	for name, bad := range map[string]string{
		"empty":           "",
		"trailing data":   s + "{}",
		"white space":     " " + s,
		"unknown version": strings.Replace(s, `"version":1`, `"version":2`, 1),
		"unknown field":   strings.Replace(s, `"version":1`, `"version":1,"fail_open":true`, 1),
		"duplicate key":   strings.Replace(s, `"high":"block"`, `"high":"allow","high":"block"`, 1),
		"no rules":        `{"version":1,"rules":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := DecodePolicy([]byte(bad))
			assert.ErrorIs(t, err, ErrInvalidPolicy)
		})
	}

	_, err = Policy{}.Encode()
	assert.ErrorIs(t, err, ErrInvalidPolicy)
}

func TestPolicyForTarget(t *testing.T) {
	p, err := NewPolicy([]PolicyRule{policyRule("a", "ttcp_1")})
	require.NoError(t, err)

	trigger, table, ok := p.ForTarget("ttcp_1")
	require.True(t, ok)
	assert.True(t, trigger.Matches("DROP TABLE x"))
	assert.False(t, trigger.Matches("select 1"))
	assert.Equal(t, ActionBlock, table.Action(LevelHigh))

	_, _, ok = p.ForTarget("ttcp_2")
	assert.False(t, ok)
	_, _, ok = Policy{}.ForTarget("ttcp_1")
	assert.False(t, ok)

	every := policyRule("all")
	every.AllTargets, every.AllStatements, every.Triggers = true, true, nil
	p, err = NewPolicy([]PolicyRule{every})
	require.NoError(t, err)
	trigger, _, ok = p.ForTarget("tssh_9")
	require.True(t, ok)
	assert.True(t, trigger.Matches("select 1"))
	_, _, ok = p.ForTarget("")
	assert.False(t, ok)
}
