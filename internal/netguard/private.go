// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package netguard

import (
	"net/netip"
	"slices"
)

var (
	privatePrefixes = mustPrefixes(
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"fc00::/7",
	)
	// metadataPrefixes are cloud metadata addresses inside fc00::/7.
	metadataPrefixes = mustPrefixes(
		"fd00:ec2::/32",
		"fd20:ce::/32",
		"fd00:c1::/32",
	)
	loopbackPrefixes = mustPrefixes("127.0.0.0/8", "::1/128")
)

// PrivatePrefix reports whether all of p is private network address space
// without a cloud metadata address, so that an operator may be allowed to open
// it. Loopback, link-local and the other special ranges are not.
func PrivatePrefix(p netip.Prefix) bool {
	return !slices.ContainsFunc(metadataPrefixes, p.Overlaps) && within(p, privatePrefixes)
}

// LoopbackPrefix reports whether all of p is loopback address space.
func LoopbackPrefix(p netip.Prefix) bool { return within(p, loopbackPrefixes) }

func within(p netip.Prefix, ranges []netip.Prefix) bool {
	return p.IsValid() && slices.ContainsFunc(ranges, func(q netip.Prefix) bool {
		return p.Bits() >= q.Bits() && q.Contains(p.Addr())
	})
}
