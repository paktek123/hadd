// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimfilter

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	f, err := Parse(`USERNAME Eq "a \"b\"@example.com"`, "userName", "externalId")
	require.NoError(t, err)
	assert.Equal(t, Filter{Attribute: "userName", Value: `a "b"@example.com`}, f)
	for _, bad := range []string{
		"", "userName", "userName eq", "userName eq bob", `userName co "b"`, `password eq "x"`,
		`userName eq "a" or userName eq "b"`, `userName eq "a" x`, `userName eq 1`, `userName eq "`,
		`userName eq "` + strings.Repeat("a", 2000) + `"`,
	} {
		_, err := Parse(bad, "userName")
		assert.ErrorIs(t, err, ErrUnsupported, bad)
	}
	_, err = Parse(`userName eq "a"`)
	assert.ErrorIs(t, err, ErrUnsupported)
}
