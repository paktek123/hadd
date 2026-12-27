// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimtoken

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestToken(t *testing.T) {
	tok, hash, err := New()
	require.NoError(t, err)
	other, _, err := New()
	require.NoError(t, err)
	assert.NotEqual(t, tok, other)
	assert.NoError(t, CheckHeader("Bearer "+tok, hash))
	assert.NoError(t, CheckHeader("bearer "+tok, hash))
	for _, h := range []string{"", tok, "Basic " + tok, "Bearer " + other, "Bearer  " + tok, "Bearer " + tok + "x", "Bearer " + tok[:len(tok)-1]} {
		assert.ErrorIs(t, CheckHeader(h, hash), ErrUnauthorized)
	}
	assert.ErrorIs(t, CheckHeader("Bearer "+tok, nil), ErrUnauthorized)
	assert.ErrorIs(t, CheckHeader("Bearer "+tok, hash[:16]), ErrUnauthorized)
}
