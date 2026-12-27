// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The grant that "hadd access-requests create -target" builds is accepted.
func TestTargetFlagGrantIsSupported(t *testing.T) {
	for _, id := range []string{"ttcp_abcdefghij", "tssh_abcdefghij", "trdp_abcdefghij", "tkube_abcdefghij"} {
		assert.NoError(t, checkSupported("p_1234567890", []string{"ids=" + id + ";type=target;actions=authorize-session"}), id)
	}
}
