// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authenticate

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecondFactorAttributes(t *testing.T) {
	login := map[string]any{"mfa_required": true, "challenge": "chal"}

	got, err := secondFactorAttributes(login, " 012345\n")
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"challenge": "chal", "code": "012345"}, got)

	got, err = secondFactorAttributes(login, "abcde-fghij")
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"challenge": "chal", "recovery_code": "abcde-fghij"}, got)

	_, err = secondFactorAttributes(login, "  ")
	assert.Error(t, err)
	_, err = secondFactorAttributes(map[string]any{"mfa_required": true}, "012345")
	assert.Error(t, err)
}
