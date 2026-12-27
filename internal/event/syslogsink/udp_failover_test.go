// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package syslogsink_test

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/event/syslogsink"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A UDP collector name whose first address cannot be reached is sent to on the
// next one. A link-local address without a zone cannot be connected to.
func TestUDPTriesTheNextAddress(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer pc.Close()
	_, port, err := net.SplitHostPort(pc.LocalAddr().String())
	require.NoError(t, err)

	s, err := syslogsink.New(syslogsink.Config{
		Network:      syslogsink.UDP,
		Address:      net.JoinHostPort("collector.test", port),
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("fe80::/10")},
		Resolver:     fakeResolver{"collector.test": {netip.MustParseAddr("fe80::1"), netip.MustParseAddr("127.0.0.1")}},
	})
	require.NoError(t, err)
	f, err := s.Frame(msg("dgram"))
	require.NoError(t, err)
	require.NoError(t, s.Send(context.Background(), [][]byte{f}))
	require.NoError(t, pc.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, 4096)
	n, _, err := pc.ReadFrom(buf)
	require.NoError(t, err)
	assert.Equal(t, string(f), string(buf[:n]))
}
