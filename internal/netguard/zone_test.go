// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package netguard

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A zone must not let an address slip past the prefix block list.
func TestBlockedIP_Zone(t *testing.T) {
	for _, s := range []string{"64:ff9b::a9fe:a9fe%1", "2002:a9fe:a9fe::1%eth0"} {
		ip := netip.MustParseAddr(s)
		assert.True(t, BlockedIP(ip), s)
		assert.False(t, AllowedIP(ip, nil), s)
	}
}
