// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package recovery

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRecovery(t *testing.T) {
	codes, stored, err := Generate()
	require.NoError(t, err)
	require.Len(t, codes, Count)
	require.Len(t, stored, Count)
	seen := map[string]bool{}
	for _, c := range codes {
		assert.Regexp(t, `^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$`, c)
		assert.False(t, seen[c])
		seen[c] = true
	}
	typed := strings.ToLower(strings.ReplaceAll(codes[3], "-", " "))
	rest, err := Consume(stored, typed)
	require.NoError(t, err)
	assert.Len(t, rest, Count-1)
	assert.Len(t, stored, Count, "input is not modified")
	_, err = Consume(rest, codes[3])
	assert.ErrorIs(t, err, ErrInvalidCode)
	_, err = Consume(rest, codes[4])
	assert.NoError(t, err)
	_, err = Consume(nil, codes[0])
	assert.ErrorIs(t, err, ErrInvalidCode)
	_, _, err = generate(bytes.NewReader(nil))
	assert.Error(t, err)
}
