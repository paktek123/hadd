// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbook

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPrintableText(t *testing.T) {
	assert.True(t, printableText("line one\n\tline two é"))
	for _, s := range []string{"d\x1b[2J", "a\rb", "a\x00", "a\u202eb"} {
		assert.False(t, printableText(s), "%q", s)
	}
}
