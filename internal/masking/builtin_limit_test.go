// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// A recorded session takes a full set of configured rules on top of the
// built-ins.
func TestEffectivePolicy_BuiltinsDoNotUseTheRuleLimit(t *testing.T) {
	var rules []PolicyRule
	for i := range DefaultLimits().MaxRules {
		r := pr(fmt.Sprintf("r%d", i), KindRegex, OriginChild)
		r.Rule.Regex = fmt.Sprintf("secret-%d", i)
		r.Rule.Replacement = "X"
		rules = append(rules, r)
	}
	p, err := EffectivePolicy(PolicyInput{RecordingEnabled: true, Rules: rules, Session: sess})
	require.NoError(t, err)
	require.Len(t, p.RuleIDs(), DefaultLimits().MaxRules+4)
}
