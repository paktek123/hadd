// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aianalyzer

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func combineRule(low, medium, high Action, triggers ...string) PolicyRule {
	return PolicyRule{
		Id: "r", AllStatements: len(triggers) == 0, Triggers: triggers,
		Actions: map[Level]Action{LevelLow: low, LevelMedium: medium, LevelHigh: high},
	}
}

func TestCombine(t *testing.T) {
	const target = "tssh_1234567890"

	t.Run("every pair of actions keeps the stricter", func(t *testing.T) {
		order := []Action{ActionAllow, ActionWarn, ActionRequireApproval, ActionBlock}
		for i, a := range order {
			for j, b := range order {
				got, err := Combine("c", target, []PolicyRule{combineRule(a, a, a), combineRule(b, b, b)})
				require.NoError(t, err)
				r, ok := got.RuleForTarget(target)
				require.True(t, ok)
				for _, l := range Levels() {
					assert.Equal(t, order[max(i, j)], r.Actions[l], "%s and %s", a, b)
				}
			}
		}
	})

	t.Run("triggers are joined", func(t *testing.T) {
		got, err := Combine("c", target, []PolicyRule{
			combineRule(ActionAllow, ActionWarn, ActionBlock, "RM", "dd"),
			combineRule(ActionAllow, ActionBlock, ActionWarn, "rm", "mkfs"),
		})
		require.NoError(t, err)
		r, _ := got.RuleForTarget(target)
		assert.Equal(t, "c", r.Id)
		assert.False(t, r.AllStatements)
		assert.Equal(t, []string{"dd", "mkfs", "rm"}, r.Triggers)
		assert.Equal(t, ActionBlock, r.Actions[LevelMedium])
		assert.Equal(t, ActionBlock, r.Actions[LevelHigh])
	})

	t.Run("all statements wins over triggers", func(t *testing.T) {
		got, err := Combine("c", target, []PolicyRule{
			combineRule(ActionAllow, ActionWarn, ActionBlock, "rm"),
			combineRule(ActionAllow, ActionWarn, ActionBlock),
		})
		require.NoError(t, err)
		r, _ := got.RuleForTarget(target)
		assert.True(t, r.AllStatements)
		assert.Empty(t, r.Triggers)
	})

	t.Run("refused", func(t *testing.T) {
		var many, more []string
		for i := range MaxRuleTriggers {
			many = append(many, fmt.Sprintf("a%d", i))
			more = append(more, fmt.Sprintf("b%d", i))
		}
		invalid := combineRule(ActionAllow, ActionWarn, "deny")
		for name, rules := range map[string][]PolicyRule{
			"no rules":          nil,
			"too many triggers": {combineRule(ActionAllow, ActionWarn, ActionBlock, many...), combineRule(ActionAllow, ActionWarn, ActionBlock, more...)},
			"an invalid rule":   {combineRule(ActionAllow, ActionWarn, ActionBlock), invalid},
		} {
			_, err := Combine("c", target, rules)
			assert.ErrorIs(t, err, ErrInvalidPolicy, name)
		}
	})
}
