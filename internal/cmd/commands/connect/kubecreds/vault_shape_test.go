// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kubecreds

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// service_account_token is read only when no other credential shape is present,
// and it is validated like any other token.
func TestParseServiceAccountTokenGuards(t *testing.T) {
	const canary = "canary-token-value"
	for name, cred := range map[string]map[string]any{
		"with client cert": {"service_account_token": canary, "client-certificate-data": "x"},
		"with client key":  {"service_account_token": canary, "client-key-data": "x"},
		"with kubeconfig":  {"service_account_token": canary, "kubeconfig": "x"},
		"with clusters":    {"service_account_token": canary, "clusters": []any{}},
		"empty":            {"service_account_token": ""},
		"not a string":     {"service_account_token": 7},
		"trailing space":   {"service_account_token": canary + " "},
		"newline":          {"service_account_token": canary + "\nx"},
	} {
		got, err := Parse(cred)
		require.Error(t, err, name)
		assert.Nil(t, got, name)
		assert.NotContains(t, err.Error(), canary, name)
	}

	// An explicit token field wins and service_account_token is not used.
	got, err := Parse(map[string]any{"token": "fake-token", "service_account_token": canary})
	require.NoError(t, err)
	assert.Equal(t, "fake-token", got.Token)
}
