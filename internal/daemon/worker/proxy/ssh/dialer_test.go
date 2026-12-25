// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh/injectauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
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

// The handler reaches the target only through the ProxyDialer: the decoded
// address is unroutable here, so a session that opens was carried by the dialer.
func TestHandler_DialsOnlyThroughProxyDialer(t *testing.T) {
	ctx := context.Background()
	pt := newPasswordTarget(t)
	clientKey := newSigner(t)
	withDecoder(t, func(context.Context, proxy.DecryptFn, *anypb.Any) (SessionConfig, []HandleOption, error) {
		return SessionConfig{
			Authorization: okAuth(),
			ClientHostKey: clientKey,
			UpstreamAddr:  "target.invalid:22",
			Credential:    injectauth.Input{Username: testUpstreamUser, Password: testUpstreamPass},
			HostKeys:      pinned(pt.hostKey),
		}, nil, nil
	})
	pb, err := anypb.New(&emptypb.Empty{})
	require.NoError(t, err)
	var dials atomic.Int32
	pd, err := proxy.NewProxyDialer(ctx, func(...proxy.Option) (net.Conn, error) {
		dials.Add(1)
		return net.Dial("tcp", pt.addr)
	})
	require.NoError(t, err)

	c1, c2 := tcpPair(t)
	fn, err := registered(t)(ctx, ctx, nil, c2, pd, okAuth().ConnectionId, pb, nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), dials.Load())
	assert.NotNil(t, pd.LastConnectionAddr())
	done := make(chan struct{})
	go func() { fn(); close(done) }()

	sc, chans, reqs, err := ssh.NewClientConn(c1, "worker", &ssh.ClientConfig{
		User:            "anyone",
		HostKeyCallback: ssh.FixedHostKey(clientKey.PublicKey()),
		Timeout:         5 * time.Second,
	})
	require.NoError(t, err)
	client := ssh.NewClient(sc, chans, reqs)
	sess, err := client.NewSession()
	require.NoError(t, err)
	_ = sess.Close()
	_ = client.Close()
	<-done
	assert.Equal(t, int32(1), dials.Load())
}
