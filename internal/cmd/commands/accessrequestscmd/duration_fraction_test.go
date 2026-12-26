// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequestscmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseDurationSecondsRefusesFractions(t *testing.T) {
	for _, in := range []string{"1500ms", "1h0.9s"} {
		_, ok := parseDurationSeconds(in)
		assert.False(t, ok, in)
	}
	got, ok := parseDurationSeconds("2000ms")
	assert.True(t, ok)
	assert.EqualValues(t, 2, got)
}
