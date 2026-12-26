// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCheckReplacement_ControlAndFormatCharacters(t *testing.T) {
	for _, s := range []string{"a\u202eb", "\u009b2J", "\u2066x", "a\nb", "\x7f", "\u200b"} {
		assert.ErrorContains(t, checkReplacement(s, 100), "control characters", "%q", s)
	}
	assert.NoError(t, checkReplacement("", 100))
}
