// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPGPPrivateKeyBlockIsMasked(t *testing.T) {
	// Throwaway text shaped like an armoured key.
	const key = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nZmFrZWtleWZha2VrZXk=\n-----END PGP PRIVATE KEY BLOCK-----"
	assert.Equal(t, "a\n[REDACTED:private_key]\nb", redactAll(t, "a\n"+key+"\nb"))
	// No end marker yet: held back and masked at end of stream.
	got := redactAll(t, "a\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nZmFrZQ==")
	assert.NotContains(t, got, "ZmFrZQ")
}
