// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseRequiredFor_Invalid(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		raw   any
		rules int
		want  error
	}{
		"other string":   {"everything", 1, ErrRequiredForInvalid},
		"empty string":   {"", 1, ErrRequiredForInvalid},
		"empty list":     {[]any{}, 1, ErrRequiredForInvalid},
		"empty id":       {[]any{""}, 1, ErrRequiredForInvalid},
		"whitespace id":  {[]any{" "}, 1, ErrRequiredForInvalid},
		"padded id":      {[]any{"tssh_123 "}, 1, ErrRequiredForInvalid},
		"no suffix":      {[]any{"tssh_"}, 1, ErrRequiredForInvalid},
		"not a target":   {[]any{"hst_123"}, 1, ErrRequiredForInvalid},
		"glob":           {[]any{"tssh_*"}, 1, ErrRequiredForInvalid},
		"non string":     {[]any{1}, 1, ErrRequiredForInvalid},
		"wrong type":     {true, 1, ErrRequiredForInvalid},
		"one bad entry":  {[]string{"tssh_123", "bad"}, 1, ErrRequiredForInvalid},
		"all, no rules":  {"all-targets", 0, ErrRequiredForNoRules},
		"list, no rules": {[]any{"tssh_123"}, 0, ErrRequiredForNoRules},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ParseRequiredFor(tc.raw, tc.rules)
			require.ErrorIs(t, err, tc.want)
			assert.False(t, got.Matches("tssh_123"))
		})
	}
}

func TestRequiredFor_Matches(t *testing.T) {
	t.Parallel()
	all, err := ParseRequiredFor("all-targets", 1)
	require.NoError(t, err)
	assert.True(t, all.Matches("tssh_123"))
	assert.True(t, all.Matches("ttcp_abc"))

	list, err := ParseRequiredFor([]any{"tssh_123", "tkube_Ab9"}, 2)
	require.NoError(t, err)
	assert.True(t, list.Matches("tssh_123"))
	assert.True(t, list.Matches("tkube_Ab9"))
	assert.False(t, list.Matches("tssh_1234"))
	assert.False(t, list.Matches("tssh_12"))
	assert.False(t, list.Matches("TSSH_123"))

	unset, err := ParseRequiredFor(nil, 0)
	require.NoError(t, err)
	assert.False(t, unset.Matches("tssh_123"))
}
