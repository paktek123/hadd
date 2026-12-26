// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aianalyzer

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTable(t *testing.T) {
	full := func(l, m, h Action) map[Level]Action {
		return map[Level]Action{LevelLow: l, LevelMedium: m, LevelHigh: h}
	}
	t.Run("maps each level", func(t *testing.T) {
		tab, err := NewTable(full(ActionAllow, ActionWarn, ActionRequireApproval))
		require.NoError(t, err)
		assert.Equal(t, ActionAllow, tab.Action(LevelLow))
		assert.Equal(t, ActionWarn, tab.Action(LevelMedium))
		assert.Equal(t, ActionRequireApproval, tab.Action(LevelHigh))
		assert.Equal(t, ActionBlock, tab.Action("critical"))
		assert.Equal(t, ActionBlock, tab.OnFailure())
	})
	t.Run("observe only tables warn on failure", func(t *testing.T) {
		tab, err := NewTable(full(ActionAllow, ActionWarn, ActionWarn))
		require.NoError(t, err)
		assert.Equal(t, ActionWarn, tab.OnFailure())
	})
	t.Run("zero value blocks", func(t *testing.T) {
		var tab Table
		assert.Equal(t, ActionBlock, tab.Action(LevelLow))
		assert.Equal(t, ActionBlock, tab.OnFailure())
	})
	t.Run("refuses incomplete or unknown entries", func(t *testing.T) {
		extra := full(ActionAllow, ActionAllow, ActionAllow)
		extra["critical"] = ActionBlock
		for name, m := range map[string]map[Level]Action{
			"nil":            nil,
			"missing level":  {LevelLow: ActionAllow, LevelMedium: ActionAllow},
			"unknown action": full(ActionAllow, "deny", ActionBlock),
			"unknown level":  extra,
		} {
			_, err := NewTable(m)
			assert.ErrorIs(t, err, ErrInvalidTable, name)
		}
	})
}
