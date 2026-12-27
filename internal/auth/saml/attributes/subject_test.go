// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package attributes

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSubject(t *testing.T) {
	got, err := Subject(persistent, "abc123")
	require.NoError(t, err)
	assert.Equal(t, "abc123", got)
	for _, c := range [][2]string{
		{"urn:oasis:names:tc:SAML:2.0:nameid-format:transient", "abc"},
		{"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress", "a@example.com"},
		{"", "abc"}, {persistent, ""}, {persistent, "  "}, {persistent, "a\nb"}, {persistent, strings.Repeat("a", 600)},
	} {
		_, err := Subject(c[0], c[1])
		assert.ErrorIs(t, err, ErrInvalid, c)
	}
}
