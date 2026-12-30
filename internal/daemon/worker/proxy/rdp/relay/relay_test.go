// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testChannels = Channels{Allowed: []uint16{1003}, Refused: []uint16{0xff00}, IO: 1003}

func tpkt(mcs ...byte) []byte {
	b := append([]byte{3, 0, 0, 0, 0x02, 0xf0, 0x80}, mcs...)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

func join(channel uint16) []byte {
	return tpkt(channelJoinRequest, 0, 6, byte(channel>>8), byte(channel))
}

func data(kind byte, channel uint16, payload ...byte) []byte {
	return tpkt(append([]byte{kind, 0, 6, byte(channel >> 8), byte(channel), 0x70, byte(len(payload))}, payload...)...)
}

// share is a share control PDU of the type, with nothing after its header.
func share(kind byte) []byte {
	return []byte{6, 0, 0x10 | kind, 0, 0xea, 0x03}
}

// redirect is a server redirection after the bytes before it, in a send data
// indication that starts with kind.
func redirect(kind byte, before ...byte) []byte {
	return data(kind, 1003, append(before, share(serverRedirect)...)...)
}

// licenseRequest is the start of a license request up to the server's X.509
// certificate chain, with the two byte length such a packet has.
func licenseRequest() []byte {
	payload := make([]byte, 300)
	copy(payload, []byte{0x80, 0, 0, 0, 0x01, 0x03, 0x2c, 0x01})
	// A certificate starts 128 bytes in, where a walk of the flags as a share
	// control length lands.
	copy(payload[128:], []byte{0x30, 0x82, 0x0a, 0x0a})
	return tpkt(append([]byte{sendDataIndication, 0, 6, 0x03, 0xeb, 0x70, 0x81, 0x2c}, payload...)...)
}

func TestRun_ServerPasses(t *testing.T) {
	t.Parallel()
	l := start(t, context.Background(), testChannels)
	for _, pdu := range [][]byte{
		tpkt(attachUserConfirm, 0, 0, 6),
		tpkt(channelJoinConfirm, 0, 0, 6, 0x03, 0xeb, 0x03, 0xeb),
		// Licensing: the error alert that says the client is valid, and a
		// license request.
		data(sendDataIndication, 1003, 0x80, 0, 0, 0, 0xff, 0x03, 0x10, 0, 7, 0, 0, 0, 2, 0, 0, 0, 4, 0, 0, 0),
		licenseRequest(),
		// A flow control PDU, a short one and another.
		data(sendDataIndication, 1003, append([]byte{0, 0x80, 0x41, 0, 0, 0, 0xea, 0x03, 4, 0, 0x16, 0}, share(7)...)...),
		tpkt(disconnectUltimatum+2, 0),
	} {
		pass(t, l.server, l.client, pdu)
	}
}

type legs struct {
	client, server net.Conn
	done           chan error
}

func start(t *testing.T, ctx context.Context, channels Channels) legs {
	t.Helper()
	client, workerClient := net.Pipe()
	workerServer, server := net.Pipe()
	deadline := time.Now().Add(10 * time.Second)
	require.NoError(t, client.SetDeadline(deadline))
	require.NoError(t, server.SetDeadline(deadline))
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	done := make(chan error, 1)
	go func() { done <- Run(ctx, workerClient, workerServer, channels) }()
	return legs{client: client, server: server, done: done}
}

func pass(t *testing.T, from, to net.Conn, pdu []byte) {
	t.Helper()
	go func() { _, _ = from.Write(pdu) }()
	got := make([]byte, len(pdu))
	_, err := io.ReadFull(to, got)
	require.NoError(t, err)
	assert.Equal(t, pdu, got)
}

func TestRun(t *testing.T) {
	t.Parallel()
	l := start(t, context.Background(), testChannels)

	pass(t, l.client, l.server, tpkt(erectDomainRequest, 1, 0, 1, 0))
	pass(t, l.client, l.server, tpkt(attachUserRequest))
	pass(t, l.client, l.server, join(1003))
	pass(t, l.client, l.server, data(sendDataRequest, 1003, 1, 2, 3))
	// Fast-path, with a short and a long length.
	pass(t, l.client, l.server, []byte{0x04, 0x03, 0xaa})
	pass(t, l.server, l.client, append([]byte{0x00, 0x80, 0xc8}, make([]byte, 197)...))
	pass(t, l.server, l.client, data(sendDataIndication, 1003, share(7)...))

	// A join of a removed channel is answered and not passed on.
	go func() { _, _ = l.client.Write(join(0xff00)) }()
	confirm := make([]byte, 15)
	_, err := io.ReadFull(l.client, confirm)
	require.NoError(t, err)
	assert.Equal(t, tpkt(channelJoinConfirm, 0, 0, 6, 0xff, 0, 0xff, 0), confirm)

	// Data on it is dropped: the next packet is the first the server gets.
	_, err = l.client.Write(data(sendDataRequest, 0xff00, 9))
	require.NoError(t, err)
	pass(t, l.client, l.server, tpkt(disconnectUltimatum+1, 0x80))

	require.NoError(t, l.client.Close())
	assert.NoError(t, <-l.done)
	_, err = l.server.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
}

func TestRun_Refused(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		fromServer bool
		pdu        []byte
	}{
		"data on an unknown channel": {pdu: data(sendDataRequest, 1004, 1)},
		"another mcs pdu":            {pdu: tpkt(sendDataIndication, 0, 6, 3, 0xeb, 0x70, 0)},
		"not x224 data":              {pdu: []byte{3, 0, 0, 8, 6, 0x80, 0, 0}},
		"short tpkt":                 {pdu: []byte{3, 0, 0, 4}},
		"encrypted fast-path":        {pdu: []byte{0x80, 0x03, 0}},
		"long join":                  {pdu: tpkt(channelJoinRequest, 0, 6, 0xff, 0, 0)},
		"redirection":                {fromServer: true, pdu: data(sendDataIndication, 1003, share(serverRedirect)...)},
		"redirection after a pdu":    {fromServer: true, pdu: redirect(sendDataIndication, share(7)...)},
		"redirection with mcs 0x69":  {fromServer: true, pdu: redirect(0x69)},
		"redirection with mcs 0x6a":  {fromServer: true, pdu: redirect(0x6a)},
		"redirection with mcs 0x6b":  {fromServer: true, pdu: redirect(0x6b)},
		"redirection after 4 bytes":  {fromServer: true, pdu: redirect(sendDataIndication, 4, 0, 0, 0)},
		"redirection after 5 bytes":  {fromServer: true, pdu: redirect(sendDataIndication, 5, 0, 0x17, 0, 0)},
		"redirection after flow":     {fromServer: true, pdu: redirect(sendDataIndication, 0, 0x80, 0x41, 0, 0, 0, 0xea, 0x03)},
		"redirection after version":  {fromServer: true, pdu: redirect(sendDataIndication, 6, 0, 0x27, 0, 0, 0)},
		"redirection as flow":        {fromServer: true, pdu: data(sendDataIndication, 1003, 0, 0x80, serverRedirect, 0, 0, 0, 0xea, 0x03)},
		"server sends a request":     {fromServer: true, pdu: tpkt(sendDataRequest, 0, 6, 3, 0xeb, 0x70, 0)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := start(t, context.Background(), testChannels)
			from, to := l.client, l.server
			if tc.fromServer {
				from, to = l.server, l.client
			}
			go func() { _, _ = from.Write(tc.pdu) }()
			got, _ := io.ReadAll(to)
			assert.Empty(t, got)
			assert.ErrorIs(t, <-l.done, ErrRefused)
		})
	}
}

func TestRun_Ends(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	l := start(t, ctx, testChannels)
	cancel()
	assert.ErrorIs(t, <-l.done, context.Canceled)

	l = start(t, context.Background(), Channels{})
	assert.ErrorIs(t, <-l.done, ErrRefused)
}

func FuzzPacket(f *testing.F) {
	f.Add(data(sendDataRequest, 1003, 1))
	f.Add(data(sendDataIndication, 1003, share(serverRedirect)...))
	f.Add(join(0xff00))
	f.Add(licenseRequest())
	f.Add([]byte{0, 0x80, 4, 1})
	f.Fuzz(func(t *testing.T, in []byte) {
		pdu, err := readPacket(bufio.NewReader(bytes.NewReader(in)))
		if err != nil {
			return
		}
		_, _, _ = fromClient(pdu, testChannels)
		if forward, _, err := fromClient(pdu, testChannels); err == nil && forward != nil {
			g := &graphics{io: testChannels.IO, infoSeen: true}
			_, _ = g.client(forward)
		}
		if checkServer(pdu) == nil {
			_ = (&graphics{io: testChannels.IO}).server(pdu)
		}
	})
}
