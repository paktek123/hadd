// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package netguard

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPrivateAndLoopbackPrefix(t *testing.T) {
	for _, c := range []struct {
		prefix            string
		private, loopback bool
	}{
		{"10.0.0.0/8", true, false},
		{"10.1.2.3/32", true, false},
		{"172.20.0.0/16", true, false},
		{"192.168.1.0/24", true, false},
		{"fd12:3456::/48", true, false},
		{"127.0.0.0/8", false, true},
		{"127.0.0.1/32", false, true},
		{"::1/128", false, true},
		{"0.0.0.0/0", false, false},
		{"::/0", false, false},
		{"10.0.0.0/7", false, false},
		{"fc00::/7", false, false}, // holds metadata addresses
		{"fd00:ec2::254/128", false, false},
		{"fd20:ce::254/128", false, false},
		{"169.254.169.254/32", false, false},
		{"fe80::/10", false, false},
		{"100.100.100.200/32", false, false},
		{"168.63.129.16/32", false, false},
		{"8.8.8.0/24", false, false},
		{"::ffff:10.0.0.0/104", false, false},
	} {
		p := netip.MustParsePrefix(c.prefix)
		assert.Equal(t, c.private, PrivatePrefix(p), c.prefix)
		assert.Equal(t, c.loopback, LoopbackPrefix(p), c.prefix)
	}
	assert.False(t, PrivatePrefix(netip.Prefix{}))
	assert.False(t, LoopbackPrefix(netip.Prefix{}))
}
