// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handler

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/handshake"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/nla"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/relay"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	connId   = "sc_1234567890"
	password = "canary-password"
)

func testCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func decrypt(_ context.Context, b []byte, m proto.Message) error { return proto.Unmarshal(b, m) }

// testDialer dials a listener on the loopback, counts the calls and returns the
// accepted end of each.
func testDialer(t *testing.T) (*proxy.ProxyDialer, *int, <-chan net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
			accepted <- c
		}
	}()
	dials := new(int)
	pd, err := proxy.NewProxyDialer(context.Background(), func(...proxy.Option) (net.Conn, error) {
		*dials++
		return net.Dial("tcp", l.Addr().String())
	})
	require.NoError(t, err)
	return pd, dials, accepted
}

func goodInput(t *testing.T) *services.RdpSessionInput {
	t.Helper()
	cred, err := proto.Marshal(&services.RdpInjectedCredential{Username: "admin", Password: password, Domain: "CORP"})
	require.NoError(t, err)
	return &services.RdpSessionInput{
		SessionId: "s_1234567890", ConnectionId: connId, TargetId: "trdp_1234567890",
		UpstreamAddress: "win.internal:3389", UpstreamServerName: "win.example.com", UpstreamCaPem: testCA(t),
		Expiration:         timestamppb.New(time.Now().Add(time.Hour)),
		InjectedCredential: cred,
	}
}

func pack(t *testing.T, m proto.Message) *anypb.Any {
	t.Helper()
	a, err := anypb.New(m)
	require.NoError(t, err)
	return a
}

func closed(t *testing.T, c net.Conn) bool {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.Read(make([]byte, 1))
	return err == io.EOF
}

func TestHandler_Refused(t *testing.T) {
	ctx := context.Background()
	h := newHandler(func(context.Context, net.Conn, net.Conn, handshake.Options) (*handshake.Conns, error) {
		t.Fatal("a refused session opens nothing")
		return nil, nil
	})
	with := func(change func(*services.RdpSessionInput)) *anypb.Any {
		in := goodInput(t)
		change(in)
		return pack(t, in)
	}
	badCred, err := proto.Marshal(&services.RdpInjectedCredential{Username: "admin"})
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		pb      *anypb.Any
		decrypt proxy.DecryptFn
	}{
		"no input":           {},
		"another input":      {pb: pack(t, &services.PlainRelaySessionInput{})},
		"no session":         {pb: with(func(in *services.RdpSessionInput) { in.SessionId = "" })},
		"no target":          {pb: with(func(in *services.RdpSessionInput) { in.TargetId = "" })},
		"another connection": {pb: with(func(in *services.RdpSessionInput) { in.ConnectionId = "sc_other" })},
		"no server name":     {pb: with(func(in *services.RdpSessionInput) { in.UpstreamServerName = "" })},
		"no CA":              {pb: with(func(in *services.RdpSessionInput) { in.UpstreamCaPem = "" })},
		"no expiration":      {pb: with(func(in *services.RdpSessionInput) { in.Expiration = nil })},
		"expired": {pb: with(func(in *services.RdpSessionInput) {
			in.Expiration = timestamppb.New(time.Now().Add(-time.Second))
		})},
		"no port":       {pb: with(func(in *services.RdpSessionInput) { in.UpstreamAddress = "win.internal" })},
		"no credential": {pb: with(func(in *services.RdpSessionInput) { in.InjectedCredential = nil })},
		"no password":   {pb: with(func(in *services.RdpSessionInput) { in.InjectedCredential = badCred })},
		"cannot decrypt": {
			pb:      pack(t, goodInput(t)),
			decrypt: func(context.Context, []byte, proto.Message) error { return errors.New(password) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.decrypt == nil {
				tc.decrypt = decrypt
			}
			pd, dials, _ := testDialer(t)
			client, worker := net.Pipe()
			defer client.Close()
			fn, err := h(ctx, ctx, tc.decrypt, worker, pd, connId, tc.pb, nil)
			require.ErrorIs(t, err, errRefused)
			assert.NotContains(t, err.Error(), password)
			assert.Nil(t, fn)
			assert.Zero(t, *dials, "a refused session must not reach the server")
			assert.True(t, closed(t, client))
		})
	}

	// A worker that cannot decrypt refuses.
	pd, dials, _ := testDialer(t)
	client, worker := net.Pipe()
	defer client.Close()
	_, err = h(ctx, ctx, nil, worker, pd, connId, pack(t, goodInput(t)), nil)
	assert.ErrorIs(t, err, errRefused)
	assert.Zero(t, *dials)
}

// The handshake gets the server's trust and the injected credential, and the
// legs it returns are relayed until the session is cancelled.
func TestHandler_Relay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in := goodInput(t)
	var got handshake.Options
	h := newHandler(func(_ context.Context, client, server net.Conn, opts handshake.Options) (*handshake.Conns, error) {
		got = opts
		// The relay only needs the two connections; their TLS is the
		// handshake's own business.
		return nil, relayPlain(ctx, client, server)
	})
	pd, dials, accepted := testDialer(t)
	client, worker := net.Pipe()
	defer client.Close()
	fn, err := h(context.Background(), ctx, decrypt, worker, pd, connId, pack(t, in), nil)
	require.NoError(t, err)
	assert.Equal(t, 1, *dials)
	done := make(chan struct{})
	go func() { fn(); close(done) }()

	// A fast-path output packet of the server reaches the client.
	packet := []byte{0x00, 0x04, 0xaa, 0xbb}
	_, err = (<-accepted).Write(packet)
	require.NoError(t, err)
	read := make([]byte, len(packet))
	_, err = io.ReadFull(client, read)
	require.NoError(t, err)
	assert.Equal(t, packet, read)

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection was not ended")
	}
	assert.Equal(t, nla.Credential{User: "admin", Domain: "CORP", Password: password}, got.Credential)
	assert.Equal(t, in.GetUpstreamCaPem(), got.ServerCA)
	assert.Equal(t, "win.example.com", got.ServerName)
	require.Len(t, got.ClientCertificate.Certificate, 1)
}

// relayPlain relays without TLS, then reports the connection as failed so the
// handler does not relay again.
func relayPlain(ctx context.Context, client, server net.Conn) error {
	if err := relay.Run(ctx, client, server, relay.Channels{Allowed: []uint16{1003}}); err != nil {
		return err
	}
	return handshake.ErrRefused
}

// The real handshake refuses a client that does not speak the protocol, and
// both connections are closed.
func TestHandler_HandshakeRefused(t *testing.T) {
	ctx := context.Background()
	pd, _, accepted := testDialer(t)
	client, worker := net.Pipe()
	defer client.Close()
	h, err := proxy.LookupHandler(proxy.RdpHandlerName)
	require.NoError(t, err)
	fn, err := h(ctx, ctx, decrypt, worker, pd, connId, pack(t, goodInput(t)), nil)
	require.NoError(t, err)
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	_, _ = client.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection was not ended")
	}
	assert.True(t, closed(t, client))
	assert.True(t, closed(t, <-accepted))
}
