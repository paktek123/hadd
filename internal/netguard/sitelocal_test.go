// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package netguard

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBlockedIPv6SiteLocal(t *testing.T) {
	for _, ip := range []string{"fec0::1", "feff:ffff::1"} {
		assert.True(t, BlockedIP(netip.MustParseAddr(ip)), ip)
	}
}
