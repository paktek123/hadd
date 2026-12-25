// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// grep --color wraps a match in escape codes; the codes must not stop it from
// being detected.
func TestColourCodesDoNotBypassDetectors(t *testing.T) {
	const on, off = "\x1b[01;31m\x1b[K", "\x1b[m\x1b[K"
	for name, secret := range map[string]string{"credit_card": testCard, "aws_access_key": testAWS, "jwt": testJWT} {
		got := redactAll(t, "found "+on+secret+off+" here")
		assert.Equal(t, "found "+on+"[REDACTED:"+name+"]"+off+" here", got, name)
	}
	// Output without a match is unchanged, escape codes included.
	assert.Equal(t, on+"hello"+off, redactAll(t, on+"hello"+off))
}
