// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckCqlshPassword(t *testing.T) {
	for _, in := range []string{"test", "te st", `te#st;=\:`} {
		require.NoError(t, checkCqlshPassword(in), in)
	}
	for _, in := range []string{"test\n[other]", "test\r", "te\x00st", " test", "test\t", "test\x1f"} {
		err := checkCqlshPassword(in)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "test")
	}
}
