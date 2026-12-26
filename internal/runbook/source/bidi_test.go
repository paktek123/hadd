// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package source

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestValidatePath_DisplayOverride(t *testing.T) {
	for _, p := range []string{"scripts/a\u202ehs.txt", "scripts/\u2066a.sh", "a\u009bb.sh"} {
		assert.ErrorIs(t, ValidatePath(p), ErrInvalidPath, "%q", p)
	}
	assert.NoError(t, ValidatePath("scripts/café.sh"))
}
