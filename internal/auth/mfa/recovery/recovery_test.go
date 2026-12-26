// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package recovery

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRecovery(t *testing.T) {
	codes, hashes, err := New()
	require.NoError(t, err)
	require.Len(t, codes, Count)
	require.Len(t, hashes, Count)
	seen := map[string]bool{}
	for i, c := range codes {
		assert.Regexp(t, `^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$`, c)
		assert.False(t, seen[c])
		seen[c] = true
		for _, typed := range []string{c, strings.ToLower(c), strings.ReplaceAll(c, "-", " ")} {
			got, err := Match(typed, hashes)
			require.NoError(t, err)
			assert.Equal(t, i, got)
		}
	}
	for _, bad := range []string{"", "AAAA-AAAA-AAAA-AAAA", codes[0] + "A", strings.Repeat("-", 100) + codes[0]} {
		_, err := Match(bad, hashes)
		assert.ErrorIs(t, err, ErrInvalidCode)
	}
	_, err = Match(codes[0], hashes[1:])
	assert.ErrorIs(t, err, ErrInvalidCode, "a used code no longer matches")
	_, err = Match(codes[0], nil)
	assert.ErrorIs(t, err, ErrInvalidCode)
}
