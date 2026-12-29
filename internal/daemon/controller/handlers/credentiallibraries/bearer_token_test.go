// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package credentiallibraries

import (
	"testing"

	"github.com/paktek123/hadd/globals"
	"github.com/stretchr/testify/assert"
)

func TestValidateMapping_BearerToken(t *testing.T) {
	bad := map[string]string{}
	validateMapping(bad, globals.BearerTokenCredentialType, map[string]any{"token_attribute": "secret_id"})
	assert.Empty(t, bad)

	for name, overrides := range map[string]map[string]any{
		"another type's mapping": {"password_attribute": "p"},
		"not a string":           {"token_attribute": 1.0},
	} {
		bad := map[string]string{}
		validateMapping(bad, globals.BearerTokenCredentialType, overrides)
		assert.Len(t, bad, 1, name)
	}
}
