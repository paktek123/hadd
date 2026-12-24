// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guardrails

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPrefixRuleSeesEveryLine(t *testing.T) {
	c := compileRules(t, rule("rm", MatchPrefix, "rm -rf", ActionDeny))
	for _, cmd := range []string{"rm -rf /", "  rm -rf /", "\trm -rf /", "\nrm -rf /", "true\n  rm -rf /"} {
		assert.Equal(t, VerdictBlock, c.Evaluate([]byte(cmd)).Verdict, "%q", cmd)
	}
	assert.Equal(t, VerdictAllow, c.Evaluate([]byte("echo rm -rf")).Verdict)
}
