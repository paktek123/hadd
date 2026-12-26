// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guardrails

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrefixRule_TrailingSpace(t *testing.T) {
	m, err := newMatcher(Rule{ID: "r1", Match: Match{Kind: MatchPrefix, Pattern: "sudo \t"}})
	require.NoError(t, err)
	for s, want := range map[string]bool{"sudo reboot": true, "sudo": true, "sudo\treboot": true, "sudoedit": false} {
		assert.Equal(t, want, m.match(s), "%q", s)
	}
}

// Trimming must never leave an empty prefix: validation refuses a blank one
// before newMatcher is reached.
func TestPrefixRule_BlankIsRefused(t *testing.T) {
	for _, p := range []string{" ", "\t\n", "\u00a0"} {
		err := validate(Rule{ID: "r1", Action: ActionDeny, Match: Match{Kind: MatchPrefix, Pattern: p}}, DefaultLimits())
		assert.Error(t, err, "%q", p)
	}
}

// Command lines lose their leading space before matching, so a pattern written
// with one must still match.
func TestPrefixRule_LeadingSpace(t *testing.T) {
	m, err := newMatcher(Rule{ID: "r1", Match: Match{Kind: MatchPrefix, Pattern: " \trm"}})
	require.NoError(t, err)
	assert.True(t, m.match("rm -rf /"))
	assert.False(t, m.match("rmdir x"))
}
