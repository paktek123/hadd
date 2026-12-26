// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package token

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestToken(t *testing.T) {
	a, da, err := New()
	require.NoError(t, err)
	b, db, err := New()
	require.NoError(t, err)
	assert.NotEqual(t, a, b)
	stored := []Digest{da, db}

	i, err := Authenticate("Bearer "+b, stored)
	require.NoError(t, err)
	assert.Equal(t, 1, i)
	_, err = Authenticate("bearer "+a, stored)
	assert.NoError(t, err)

	for _, h := range []string{"", a, "Basic " + a, "Bearer " + a + "x", "Bearer " + a[:len(a)-1], "Bearer  " + a, "Bearer "} {
		_, err := Authenticate(h, stored)
		assert.ErrorIs(t, err, ErrUnauthorized)
	}
	_, err = Authenticate("Bearer "+a, []Digest{db})
	assert.ErrorIs(t, err, ErrUnauthorized)
	_, err = Authenticate("Bearer "+a, nil)
	assert.ErrorIs(t, err, ErrUnauthorized)
	_, _, err = newToken(bytes.NewReader(nil))
	assert.Error(t, err)
}
