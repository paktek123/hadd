// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guardrails

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every compiled rule id must be accepted by the audit event constructors,
// otherwise a block by that rule would leave no audit record.
func TestCompileRefusesRuleIdsThatCannotBeAudited(t *testing.T) {
	rule := func(id string) Rule {
		return Rule{ID: id, Enabled: true, Action: ActionDeny,
			Match: Match{Kind: MatchPrefix, Pattern: "rm"}, Selectors: Selectors{AllTargets: true}}
	}
	for _, id := range []string{"no\nrm", "block-token: CANARY", "secret=CANARY", "AKIAIOSFODNN7EXAMPLE"} {
		c, err := Compile([]Rule{rule(id)}, SessionInfo{}, Limits{})
		require.Error(t, err, "%q", id)
		assert.ErrorIs(t, err, ErrInvalidRule)
		assert.NotContains(t, err.Error(), "CANARY")
		assert.Nil(t, c)
	}
	c, err := Compile([]Rule{rule("no-rm")}, SessionInfo{}, Limits{})
	require.NoError(t, err)
	_, err = NewBlockedEvent("s_1", "u_1", c.RuleIDs()[0], c.RuleSetHash(), 1, time.Now())
	assert.NoError(t, err)
}
