// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Colour codes inside a value, as `grep --color` adds them, do not hide it.
func TestColourCodesInsideAValueDoNotBypassDetectors(t *testing.T) {
	const on, off = "\x1b[01;31m\x1b[K", "\x1b[m\x1b[K"
	for name, secret := range map[string]string{"credit_card": testCard, "aws_access_key": testAWS} {
		got := redactAll(t, "found "+on+secret[:4]+off+secret[4:]+" here")
		assert.NotContains(t, got, secret[4:], name)
		assert.Contains(t, got, "[REDACTED:"+name+"]", name)
		assert.Contains(t, got, " here", name)
	}
	// A two byte sequence before a value does not hide it either.
	assert.NotContains(t, redactAll(t, "\x1b(B"+testAWS+" x"), testAWS)
}
