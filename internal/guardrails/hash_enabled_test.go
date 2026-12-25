// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guardrails

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHashRulesCoversEnabled(t *testing.T) {
	r := Rule{ID: "r1", ScopeID: "p_1", Action: ActionDeny, Match: Match{Kind: MatchPrefix, Pattern: "rm"}, Enabled: true}
	on := HashRules([]Rule{r})
	r.Enabled = false
	assert.NotEqual(t, on, HashRules([]Rule{r}), "disabling a rule must change the hash")
}
