// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A replacement the audit would refuse is refused when the rule is compiled,
// not on the first match of a live session.
func TestCheckReplacementRefusesUnauditableLabels(t *testing.T) {
	for _, s := range []string{"password=****", "token: [hidden]", strings.Repeat("x", 200)} {
		assert.Error(t, checkReplacement(s, 1024), s)
	}
	assert.NoError(t, checkReplacement("[hidden]", 1024))
	assert.NoError(t, checkReplacement("", 1024))
}
