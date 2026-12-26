// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package filter

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	for in, want := range map[string]Equals{
		`userName eq "alice@example.com"`: {"userName", "alice@example.com"},
		`  USERNAME EQ "a b"  `:           {"userName", "a b"},
		`externalId eq "x\"y"`:            {"externalId", `x"y`},
		`displayName eq ""`:               {"displayName", ""},
	} {
		got, err := Parse(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{
		"", "userName", "userName pr", `userName ne "a"`, `password eq "a"`, "userName eq a",
		"userName eq 1", "userName eq null", `userName eq "a" or userName eq "b"`,
		`userName eq "a`, `userName eq "` + strings.Repeat("a", MaxLen) + `"`,
	} {
		_, err := Parse(in)
		assert.ErrorIs(t, err, ErrUnsupported, in)
	}
}
