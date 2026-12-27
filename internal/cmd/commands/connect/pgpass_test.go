// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPgpassLine(t *testing.T) {
	for in, want := range map[string]string{
		"test":     "*:*:*:*:test",
		"a:b":      `*:*:*:*:a\:b`,
		`a\b`:      `*:*:*:*:a\\b`,
		`a\:b`:     `*:*:*:*:a\\\:b`,
		" spaced ": "*:*:*:*: spaced ",
	} {
		got, err := pgpassLine(in)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	for _, in := range []string{"test\nother", "test\r", "test\x00x"} {
		got, err := pgpassLine(in)
		require.Error(t, err)
		assert.Empty(t, got)
		assert.NotContains(t, err.Error(), "test")
	}
}
