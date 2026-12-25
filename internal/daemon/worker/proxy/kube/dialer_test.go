// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"context"
	"net"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
)

// testDialer returns a ProxyDialer that connects to addr.
func testDialer(t *testing.T, addr string) *proxy.ProxyDialer {
	t.Helper()
	d, err := proxy.NewProxyDialer(context.Background(), func(...proxy.Option) (net.Conn, error) {
		return net.Dial("tcp", addr)
	})
	require.NoError(t, err)
	return d
}

// The api server is reached only through the ProxyDialer: without one the
// session is refused and the client connection closed.
func TestHandleProxyRefusesWithoutDialer(t *testing.T) {
	addr, ca := fakeAPIServer(t)
	setDecoder(t, func(context.Context, proxy.DecryptFn, *anypb.Any) (SessionConfig, error) {
		return SessionConfig{Config: Config{Address: addr, CAPEM: ca, ServerName: "example.com"}, ConnectionId: "sc_1"}, nil
	})
	server, client := net.Pipe()
	defer server.Close()
	fn, err := handleProxy(context.Background(), context.Background(), nil, client, nil, "sc_1", anyMsg(t), nil)
	require.Error(t, err)
	assert.Nil(t, fn)
	assert.True(t, closed(t, server))
}
