// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"net/http"
	"net/netip"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/httpproxy/guard"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func httpCommand(sessionType string, flags httpFlags) *Command {
	return &Command{
		Func:      "http",
		httpFlags: flags,
		sessInfo:  SessionInfo{Type: sessionType, Endpoint: "tcp://app.internal:8443"},
	}
}

func TestResolveHttpScheme(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	for name, tc := range map[string]struct {
		sessionType string
		flags       httpFlags
		addr        netip.Addr
		want        string
		refused     bool
	}{
		"tcp default":          {sessionType: "tcp", addr: loopback, want: "https"},
		"tcp keeps http":       {sessionType: "tcp", flags: httpFlags{flagHttpScheme: "http"}, addr: loopback, want: "http"},
		"tcp keeps host":       {sessionType: "tcp", flags: httpFlags{flagHttpHost: "a.test"}, addr: loopback, want: "https"},
		"http default":         {sessionType: "http", addr: loopback, want: "http"},
		"http explicit":        {sessionType: "http", flags: httpFlags{flagHttpScheme: "http"}, addr: netip.MustParseAddr("::1"), want: "http"},
		"http refuses https":   {sessionType: "http", flags: httpFlags{flagHttpScheme: "https"}, addr: loopback, refused: true},
		"http refuses host":    {sessionType: "http", flags: httpFlags{flagHttpHost: "a.test"}, addr: loopback, refused: true},
		"http refuses network": {sessionType: "http", addr: netip.MustParseAddr("0.0.0.0"), refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			c := httpCommand(tc.sessionType, tc.flags)
			err := c.resolveHttpScheme(tc.addr)
			if tc.refused {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, c.flagHttpScheme)
		})
	}
}

// What curl is told to request for an http target passes the worker's check of
// who a request is addressed to.
func TestBuildArgsForHttpTarget(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:5000", "[::1]:5000"} {
		c := httpCommand("http", httpFlags{flagHttpStyle: "curl", flagHttpPath: "/a"})
		require.NoError(t, c.resolveHttpScheme(netip.MustParseAddr("127.0.0.1")))
		args, err := c.httpFlags.buildArgs(c, "5000", "127.0.0.1", addr)
		require.NoError(t, err)
		require.Equal(t, []string{"--noproxy", "*", "http://" + addr + "/a"}, args)

		req, err := http.NewRequest(http.MethodGet, args[len(args)-1], nil)
		require.NoError(t, err)
		// A server sees the path alone as the request target.
		req.URL.Scheme, req.URL.Host = "", ""
		assert.NoError(t, guard.Check(req))
	}
}

func TestBuildArgsForTcpTargetKeepsHost(t *testing.T) {
	c := httpCommand("tcp", httpFlags{flagHttpStyle: "curl"})
	require.NoError(t, c.resolveHttpScheme(netip.MustParseAddr("127.0.0.1")))
	args, err := c.httpFlags.buildArgs(c, "5000", "127.0.0.1", "127.0.0.1:5000")
	require.NoError(t, err)
	assert.Equal(t, []string{"-H", "Host: app.internal", "--resolve", "app.internal:5000:127.0.0.1", "https://app.internal:5000"}, args)
}
