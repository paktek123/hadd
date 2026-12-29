// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"testing"

	"github.com/paktek123/hadd/globals"
	"github.com/stretchr/testify/assert"
)

// A json credential can only be injected into the targets that use its token.
func TestJsonCredentialInjectableIntoHttpTargetsOnly(t *testing.T) {
	assert.Contains(t, injectableCredentialPrefixes("thttp_1234567890"), globals.JsonCredentialPrefix)
	for _, id := range []string{"ttcp_1234567890", "tssh_1234567890", "trdp_1234567890", "tkube_1234567890", ""} {
		assert.NotContains(t, injectableCredentialPrefixes(id), globals.JsonCredentialPrefix, id)
	}
}
