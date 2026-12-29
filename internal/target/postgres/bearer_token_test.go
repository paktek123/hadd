// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package postgres

import (
	"testing"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/credential"
	"github.com/paktek123/hadd/internal/target"
	"github.com/stretchr/testify/assert"
)

// A database session cannot use a bearer token, so a library that issues one
// is refused.
func TestVetCredentialSources_RefusesBearerToken(t *testing.T) {
	lib, err := target.NewCredentialLibrary(t.Context(), "t_1234567890", "clvlt_1234567890",
		credential.InjectedApplicationPurpose, string(globals.BearerTokenCredentialType))
	assert.NoError(t, err)
	assert.Error(t, targetHooks{}.VetCredentialSources(t.Context(), []*target.CredentialLibrary{lib}, nil))
}
