// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guardrails

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func storedRule(id, pattern string) Rule {
	return Rule{
		ID: id, Name: id, ScopeID: "p_1", Enabled: true, Action: ActionDeny,
		Match:     Match{Kind: MatchPrefix, Pattern: pattern},
		Selectors: Selectors{AllTargets: true},
	}
}

func loads(rules ...Rule) func() ([]Rule, error) {
	return func() ([]Rule, error) { return rules, nil }
}

func TestCompileWithStored(t *testing.T) {
	session := SessionInfo{TargetID: "tssh_1", ScopeIDs: []string{"p_1"}}
	configured := []Rule{storedRule("gr_config", "shutdown")}

	c, err := CompileWithStored(configured, loads(storedRule("gr_stored", "reboot")), session, Limits{})
	require.NoError(t, err)
	require.Equal(t, 2, c.Len())
	require.ElementsMatch(t, []string{"gr_config", "gr_stored"}, c.RuleIDs())

	c, err = CompileWithStored(configured, loads(), session, Limits{})
	require.NoError(t, err)
	require.Equal(t, []string{"gr_config"}, c.RuleIDs())
}

func TestCompileWithStoredRefuses(t *testing.T) {
	session := SessionInfo{TargetID: "tssh_1", ScopeIDs: []string{"p_1"}}
	configured := []Rule{storedRule("gr_config", "shutdown")}
	disabled := storedRule("gr_config", "shutdown")
	disabled.Enabled = false
	bad := storedRule("gr_stored", "x")
	bad.Match = Match{Kind: MatchRegexp, Pattern: "("}

	tests := map[string]struct {
		load   func() ([]Rule, error)
		limits Limits
		want   error
	}{
		"no loader":           {nil, Limits{}, ErrStoredRules},
		"load error":          {func() ([]Rule, error) { return nil, errors.New("canary") }, Limits{}, ErrStoredRules},
		"disables configured": {loads(disabled), Limits{}, nil},
		"invalid stored rule": {loads(bad), Limits{}, nil},
		"too many together":   {loads(storedRule("gr_stored", "x")), Limits{MaxRules: 1}, nil},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			c, err := CompileWithStored(configured, tc.load, session, tc.limits)
			require.Error(t, err)
			require.Nil(t, c)
			require.NotContains(t, err.Error(), "canary")
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
			}
		})
	}
}
