// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionrecordingscmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMaskingRuleSets(t *testing.T) {
	assert.Equal(t, "unknown", maskingRuleSets(nil))
	assert.Equal(t, "none", maskingRuleSets([]string{""}))
	assert.Equal(t, "none, abc", maskingRuleSets([]string{"", "abc"}))
}
