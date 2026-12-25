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
