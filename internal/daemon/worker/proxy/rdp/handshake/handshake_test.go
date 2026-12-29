// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handshake

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/negotiation"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/nla"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func berLen(n int) []byte {
	return []byte{0x82, byte(n >> 8), byte(n)}
}

func perLen(n int) []byte {
	return []byte{0x80 | byte(n>>8), byte(n)}
}

func block(kind uint16, data []byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, kind)
	b = binary.LittleEndian.AppendUint16(b, uint16(4+len(data)))
	return append(b, data...)
}

// connectInitial is a Connect Initial that asks for the named channels.
func connectInitial(names ...string) []byte {
	core := make([]byte, 212)
	binary.LittleEndian.PutUint32(core[208:], negotiation.ProtocolSSL)
	net := binary.LittleEndian.AppendUint32(nil, uint32(len(names)))
	for _, n := range names {
		entry := make([]byte, 12)
		copy(entry, n)
		net = append(net, entry...)
	}
	data := append(block(0xc001, core), block(0xc003, net)...)
	gcc := append([]byte{0x00, 0x08, 0x00, 0x10, 0x00, 0x01, 0xc0, 0x00, 'D', 'u', 'c', 'a'}, perLen(len(data))...)
	gcc = append(gcc, data...)
	user := append([]byte{0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01}, perLen(len(gcc))...)
	user = append(user, gcc...)
	body := []byte{0x04, 0x01, 0x01, 0x04, 0x01, 0x01, 0x01, 0x01, 0xff}
	for range 3 {
		body = append(body, 0x30, 0x03, 0x02, 0x01, 0x22)
	}
	body = append(append(append(body, 0x04), berLen(len(user))...), user...)
	out := []byte{3, 0, 0, 0, 0x02, 0xf0, 0x80, 0x7f, 0x65}
	out = append(append(out, berLen(len(body))...), body...)
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
	return out
}

// request is a connection request offering the protocols.
func request(protocols uint32) []byte {
	b := []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[15:], protocols)
	return b
}

func testOptions(t *testing.T) Options {
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.StartTLS()
	t.Cleanup(s.Close)
	cert := s.TLS.Certificates[0]
	return Options{
		ClientCertificate: cert,
		ServerCA:          string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})),
		ServerName:        "example.com",
		Credential:        nla.Credential{User: "injected", Password: "fake-password"},
	}
}

type outcome struct {
	conns *Conns
	err   error
	// forwarded is the MCS packet the server received.
	forwarded []byte
	// response is the Connect Response the client received.
	response []byte
	// confirm is what the client was answered.
	confirm []byte
	// reached is true when the server received a connection request.
	reached bool
}

// connectResponse is the reply of a server that was asked for no channels and
// has a message channel.
func connectResponse() []byte {
	data := append(block(0x0c01, []byte{4, 0, 8, 0, 3, 0, 0, 0}), block(0x0c03, []byte{0xeb, 0x03, 0, 0})...)
	data = append(data, block(0x0c04, []byte{0xec, 0x03})...)
	user := []byte{0x00, 0x05, 0x00, 0x14, 0x7c, 0x00, 0x01, 0x2a}
	user = append(user, 0x14, 0x76, 0x0a, 0x01, 0x01, 0x00, 0x01, 0xc0, 0x00, 'M', 'c', 'D', 'n')
	user = append(append(user, perLen(len(data))...), data...)
	body := []byte{0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x03, 0x02, 0x01, 0x22, 0x04}
	body = append(append(body, berLen(len(user))...), user...)
	out := append([]byte{3, 0, 0, 0, 0x02, 0xf0, 0x80, 0x7f, 0x66}, berLen(len(body))...)
	out = append(out, body...)
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
	return out
}

// run connects a fake client and a fake server through open.
func run(t *testing.T, opts Options, offered uint32, authenticate authenticator) outcome {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, workerClient := net.Pipe()
	workerServer, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline := time.Now().Add(10 * time.Second)
	require.NoError(t, client.SetDeadline(deadline))
	require.NoError(t, server.SetDeadline(deadline))

	var out outcome
	serverCert := testOptions(t).ClientCertificate
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		req, err := negotiation.ReadRequest(server)
		if err != nil {
			return
		}
		out.reached = true
		if req.Select(server, negotiation.ProtocolHybrid) != nil {
			return
		}
		conn := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{serverCert}})
		out.forwarded, _ = readTPKT(conn)
		_, _ = conn.Write(connectResponse())
		_, _ = io.Copy(io.Discard, conn)
	}()
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		if _, err := client.Write(request(offered)); err != nil {
			return
		}
		confirm := make([]byte, 19)
		if _, err := io.ReadFull(client, confirm); err != nil {
			return
		}
		out.confirm = confirm
		conn := tls.Client(client, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- test client
		_, _ = conn.Write(connectInitial("cliprdr", "rdpdr"))
		out.response, _ = readTPKT(conn)
		_, _ = io.Copy(io.Discard, conn)
	}()

	out.conns, out.err = open(ctx, workerClient, workerServer, opts, authenticate)
	_ = workerClient.Close()
	_ = workerServer.Close()
	<-serverDone
	<-clientDone
	return out
}

func accept(context.Context, *tls.Conn, nla.Credential) error { return nil }

func TestOpen(t *testing.T) {
	t.Parallel()
	var signedIn nla.Credential
	out := run(t, testOptions(t), negotiation.ProtocolSSL|negotiation.ProtocolHybrid,
		func(_ context.Context, c *tls.Conn, cred nla.Credential) error {
			assert.NotEmpty(t, c.ConnectionState().VerifiedChains)
			signedIn = cred
			return nil
		})
	require.NoError(t, out.err)
	assert.Equal(t, "injected", signedIn.User)
	require.NotEmpty(t, out.confirm)
	assert.Equal(t, byte(negotiation.ProtocolSSL), out.confirm[15])
	require.NotNil(t, out.conns.Channels)
	assert.Equal(t, []string{"cliprdr", "rdpdr"}, out.conns.Channels.Removed)
	require.NotEmpty(t, out.forwarded)
	assert.False(t, bytes.Contains(out.forwarded, []byte("cliprdr")))
	assert.False(t, bytes.Contains(out.forwarded, []byte("rdpdr")))
	assert.Equal(t, []uint16{1003, 1004}, out.conns.Relay.Allowed)
	assert.Equal(t, []uint16{0xff00, 0xff01}, out.conns.Relay.Refused)
	require.NotEmpty(t, out.response)
}

func TestOpen_Refused(t *testing.T) {
	t.Parallel()
	refused := errors.New("sign-in refused")
	cases := map[string]struct {
		change  func(*Options)
		offered uint32
		auth    authenticator
		reached bool
	}{
		"no ca":                 {change: func(o *Options) { o.ServerCA = "" }},
		"no server name":        {change: func(o *Options) { o.ServerName = "" }},
		"no client certificate": {change: func(o *Options) { o.ClientCertificate = tls.Certificate{} }},
		"no password":           {change: func(o *Options) { o.Credential.Password = "" }},
		"client without tls":    {offered: 0},
		"wrong server name":     {change: func(o *Options) { o.ServerName = "other.invalid" }, offered: negotiation.ProtocolSSL, reached: true},
		"sign-in refused": {
			offered: negotiation.ProtocolSSL,
			auth:    func(context.Context, *tls.Conn, nla.Credential) error { return refused },
			reached: true,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := testOptions(t)
			if tc.change != nil {
				tc.change(&opts)
			}
			auth := tc.auth
			if auth == nil {
				auth = accept
			}
			out := run(t, opts, tc.offered, auth)
			assert.Error(t, out.err)
			assert.Nil(t, out.conns)
			assert.Equal(t, tc.reached, out.reached)
			assert.Empty(t, out.forwarded)
			// The client is never told to go on: at most it gets a failure.
			if len(out.confirm) > 0 {
				assert.Equal(t, byte(3), out.confirm[11])
			}
		})
	}
}

func TestOpen_ContextEnds(t *testing.T) {
	t.Parallel()
	client, workerClient := net.Pipe()
	workerServer, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := Open(ctx, workerClient, workerServer, testOptions(t))
	assert.Error(t, err)
}
