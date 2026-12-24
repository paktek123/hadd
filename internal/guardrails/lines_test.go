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

func TestReviewAndAnchoredRegexpRulesSeeEveryLine(t *testing.T) {
	review := compileRules(t, rule("reboot", MatchPrefix, "reboot", ActionRequireReview))
	assert.Equal(t, VerdictReview, review.Evaluate([]byte("true\n  reboot now")).Verdict)

	anchored := compileRules(t, rule("dd", MatchRegexp, "^dd ", ActionDeny))
	assert.Equal(t, VerdictBlock, anchored.Evaluate([]byte("true\n  dd if=/dev/zero")).Verdict)
	assert.Equal(t, VerdictAllow, anchored.Evaluate([]byte("echo dd ")).Verdict)
}
