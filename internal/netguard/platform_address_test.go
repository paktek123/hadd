// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package netguard

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPlatformAndRelayAddressesAreBlocked(t *testing.T) {
	for _, s := range []string{"168.63.129.16", "::ffff:168.63.129.16", "192.88.99.1"} {
		assert.True(t, BlockedIP(netip.MustParseAddr(s)), s)
	}
	assert.False(t, BlockedIP(netip.MustParseAddr("168.63.129.17")))
}
