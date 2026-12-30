// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var le = binary.LittleEndian

// long is data with a two byte length.
func long(kind byte, channel uint16, payload []byte) []byte {
	head := []byte{kind, 0, 6, byte(channel >> 8), byte(channel), 0x70, 0x80 | byte(len(payload)>>8), byte(len(payload))}
	return tpkt(append(head, payload...)...)
}

// clientInfo is the start of a client info packet with the info flags.
func clientInfo(flags uint32) []byte {
	b := make([]byte, 12)
	le.PutUint16(b, secInfoPkt)
	le.PutUint32(b[8:], flags)
	return b
}

// capSet is a capability set of size bytes, every byte after its header set.
func capSet(kind uint16, size int) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = 0xff
	}
	le.PutUint16(b, kind)
	le.PutUint16(b[2:], uint16(size))
	return b
}

// confirm is a Confirm Active share control PDU with the capability sets.
func confirm(sets ...[]byte) []byte {
	all := slices.Concat(sets...)
	body := []byte{0xea, 0x03, 0x01, 0x00, 0xea, 0x03, 4, 0, 0, 0, 'h', 'a', 'd', 0, byte(len(sets)), 0, 0, 0}
	le.PutUint16(body[8:], uint16(4+len(all)))
	body = append(body, all...)
	head := []byte{0, 0, 0x13, 0, 0xef, 0x03}
	le.PutUint16(head, uint16(len(head)+len(body)))
	return append(head, body...)
}

// serverData is a share data PDU with the pduType2, compression type and
// payload.
func serverData(pduType2, compression byte, payload ...byte) []byte {
	b := make([]byte, 18, 18+len(payload))
	le.PutUint16(b, uint16(18+len(payload)))
	b[2], b[14], b[15] = 0x17, pduType2, compression
	return append(b, payload...)
}

func TestGraphicsClient_Info(t *testing.T) {
	t.Parallel()
	// INFO_MOUSE and INFO_UNICODE stay, compression goes.
	in := data(sendDataRequest, 1003, clientInfo(0x11|0x80|0x0600)...)
	out, err := (&graphics{io: 1003}).client(in)
	require.NoError(t, err)
	assert.Equal(t, data(sendDataRequest, 1003, clientInfo(0x11)...), out)
	assert.Equal(t, data(sendDataRequest, 1003, clientInfo(0x11|0x80|0x0600)...), in, "the packet read is not changed")

	for name, pdu := range map[string][]byte{
		"not client info": data(sendDataRequest, 1003, share(confirmActive)...),
		"too short":       data(sendDataRequest, 1003, clientInfo(0)[:11]...),
		"encrypted":       data(sendDataRequest, 1003, append([]byte{secInfoPkt | secEncrypt}, clientInfo(0)[1:]...)...),
		"wrong length":    append(data(sendDataRequest, 1003, clientInfo(0)...), 0),
		"fragmented":      tpkt(sendDataRequest, 0, 6, 3, 0xeb, 0x70, 0xc1, 0),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := (&graphics{io: 1003}).client(pdu)
			assert.ErrorIs(t, err, ErrRefused)
		})
	}
}

func TestGraphicsClient_ConfirmActive(t *testing.T) {
	t.Parallel()
	const general = 0x0001
	sets := [][]byte{
		capSet(general, 24), capSet(capOrder, orderCapLen), capSet(capBitmap, 28),
		capSet(capOffscreenCache, 12), capSet(capDrawNineGrid, 12), capSet(capDrawGdiPlus, 40),
		capSet(capWindowList, 11), capSet(capSurfaceCommands, 12), capSet(capDesktopComposer, 6),
	}
	in := long(sendDataRequest, 1003, confirm(sets...))
	out, err := (&graphics{io: 1003, infoSeen: true}).client(in)
	require.NoError(t, err)

	want := make([][]byte, len(sets))
	for i := range sets {
		want[i] = slices.Clone(sets[i])
	}
	order := want[1][4:]
	order[30] = 0x7f
	clear(order[32:64])
	clear(order[66:68])
	want[2][4+19] = 0xf9
	for _, i := range []int{3, 4, 5, 6, 7} {
		clear(want[i][4:8])
	}
	clear(want[8][4:6])
	assert.Equal(t, long(sendDataRequest, 1003, confirm(want...)), out)

	// A Confirm Active after another PDU in the same packet is rewritten too.
	two := long(sendDataRequest, 1003, append(share(dataPDU), confirm(sets...)...))
	out, err = (&graphics{io: 1003, infoSeen: true}).client(two)
	require.NoError(t, err)
	assert.Equal(t, long(sendDataRequest, 1003, append(share(dataPDU), confirm(want...)...)), out)
}

func TestGraphicsClient_Refused(t *testing.T) {
	t.Parallel()
	order, bitmap := capSet(capOrder, orderCapLen), capSet(capBitmap, 28)
	extra := append(confirm(order, bitmap), 0, 0, 0, 0)
	le.PutUint16(extra, uint16(len(extra)))
	tooLong := confirm(order, bitmap)
	le.PutUint16(tooLong, uint16(len(tooLong)+1))
	for name, payload := range map[string][]byte{
		"no order set":       confirm(bitmap),
		"no bitmap set":      confirm(order),
		"short order set":    confirm(capSet(capOrder, orderCapLen-1), bitmap),
		"short bitmap set":   confirm(order, capSet(capBitmap, 23)),
		"short other set":    confirm(order, bitmap, capSet(capSurfaceCommands, 7)),
		"bytes after sets":   extra,
		"length past packet": tooLong,
		"no capabilities":    share(confirmActive),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := (&graphics{io: 1003, infoSeen: true}).client(long(sendDataRequest, 1003, payload))
			assert.ErrorIs(t, err, ErrRefused)
		})
	}
}

func TestGraphicsClient_Passes(t *testing.T) {
	t.Parallel()
	for name, pdu := range map[string][]byte{
		"fast-path input": {0, 4, 1, 2},
		"another channel": data(sendDataRequest, 1004, 1, 2, 3, 4, 5),
		"channel join":    join(1003),
		"licensing":       data(sendDataRequest, 1003, secLicensePkt, 0, 0, 0, 0x13, 0x03, 0xff, 0xff),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := (&graphics{io: 1003, infoSeen: true}).client(pdu)
			require.NoError(t, err)
			assert.Equal(t, pdu, out)
		})
	}
}

func TestGraphicsServer(t *testing.T) {
	t.Parallel()
	indication := func(payload []byte) []byte { return data(sendDataIndication, 1003, payload...) }
	for name, tc := range map[string]struct {
		pdu     []byte
		refused bool
	}{
		"bitmap update":           {pdu: indication(serverData(dataUpdate, 0, 1, 0))},
		"synchronize update":      {pdu: indication(serverData(dataUpdate, 0, 3, 0))},
		"other data":              {pdu: indication(serverData(0x1f, 0))},
		"compression not used":    {pdu: indication(serverData(0x1f, 0x01))},
		"orders":                  {pdu: indication(serverData(dataUpdate, 0, 0, 0)), refused: true},
		"unknown update":          {pdu: indication(serverData(dataUpdate, 0, 4, 0)), refused: true},
		"compressed":              {pdu: indication(serverData(dataUpdate, 0x21, 1, 0)), refused: true},
		"orders after others":     {pdu: indication(append(share(demandActive), serverData(dataUpdate, 0, 0, 0)...)), refused: true},
		"update without a type":   {pdu: indication(serverData(dataUpdate, 0)), refused: true},
		"data header cut short":   {pdu: indication(share(dataPDU)), refused: true},
		"license request":         {pdu: licenseRequest()},
		"another channel":         {pdu: data(sendDataIndication, 1004, share(dataPDU)...)},
		"fast-path bitmap":        {pdu: []byte{0, 6, 0x01, 1, 0, 9}},
		"fast-path two updates":   {pdu: []byte{0, 8, 0x03, 0, 0, 0x01, 0, 0}},
		"fast-path no flag":       {pdu: []byte{0, 7, 0x81, 0x01, 1, 0, 9}},
		"fast-path orders":        {pdu: []byte{0, 6, 0x00, 1, 0, 9}, refused: true},
		"fast-path surfaces":      {pdu: []byte{0, 6, 0x04, 1, 0, 9}, refused: true},
		"fast-path unknown":       {pdu: []byte{0, 6, 0x07, 1, 0, 9}, refused: true},
		"fast-path later orders":  {pdu: []byte{0, 8, 0x03, 0, 0, 0x00, 0, 0}, refused: true},
		"fast-path compressed":    {pdu: []byte{0, 7, 0x81, 0x21, 1, 0, 9}, refused: true},
		"fast-path reserved bits": {pdu: []byte{0, 6, 0x41, 1, 0, 9}, refused: true},
		"fast-path cut short":     {pdu: []byte{0, 6, 0x01, 2, 0, 9}, refused: true},
		"fast-path no size":       {pdu: []byte{0, 4, 0x01, 1}, refused: true},
		"fast-path no flags":      {pdu: []byte{0, 3, 0x81}, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := (&graphics{io: 1003}).server(tc.pdu)
			if tc.refused {
				assert.ErrorIs(t, err, ErrRefused)
				return
			}
			assert.NoError(t, err)
		})
	}
}

// Once the server is active, a packet that looks like a licensing one is walked.
func TestGraphicsServer_NoLicensingAfterDemandActive(t *testing.T) {
	t.Parallel()
	// Read as licensing, its first PDU would hide the orders after it.
	first := make([]byte, secLicensePkt)
	first[0] = secLicensePkt
	pdu := long(sendDataIndication, 1003, append(first, serverData(dataUpdate, 0, 0, 0)...))
	g := &graphics{io: 1003}
	assert.NoError(t, g.server(pdu))
	require.NoError(t, g.server(data(sendDataIndication, 1003, share(demandActive)...)))
	assert.ErrorIs(t, g.server(pdu), ErrRefused)
}

func TestRunCaptured_RestrictsGraphics(t *testing.T) {
	t.Parallel()
	got := make(chan captured, 4)
	l := startCaptured(t, func(fromClient bool, packet []byte) error {
		got <- captured{fromClient, string(packet)}
		return nil
	})
	// What the server and the recording get is what the worker made of it.
	_, err := l.client.Write(data(sendDataRequest, 1003, clientInfo(0x80)...))
	require.NoError(t, err)
	want := data(sendDataRequest, 1003, clientInfo(0)...)
	read := make([]byte, len(want))
	_, err = io.ReadFull(l.server, read)
	require.NoError(t, err)
	assert.Equal(t, want, read)
	// Orders end the connection and are not passed on.
	_, err = l.server.Write([]byte{0, 6, 0x00, 1, 0, 9})
	require.NoError(t, err)
	n, err := l.client.Read(make([]byte, 16))
	assert.Zero(t, n)
	assert.ErrorIs(t, err, io.EOF)
	assert.ErrorIs(t, <-l.done, ErrRefused)
	require.Len(t, got, 1)
	assert.Equal(t, captured{true, string(want)}, <-got)
}

func TestRunCaptured_NeedsTheIOChannel(t *testing.T) {
	t.Parallel()
	for _, id := range []uint16{0, 1004} {
		client, clientLeg := net.Pipe()
		server, serverLeg := net.Pipe()
		err := RunCaptured(context.Background(), clientLeg, serverLeg,
			Channels{Allowed: []uint16{1003}, IO: id}, func(bool, []byte) error { return nil })
		assert.ErrorIs(t, err, ErrRefused)
		for _, c := range []net.Conn{client, server} {
			_, err := c.Read(make([]byte, 1))
			assert.ErrorIs(t, err, io.EOF)
		}
	}
}

// A connection that is not recorded passes what a recorded one does not.
func TestRun_DoesNotRestrictGraphics(t *testing.T) {
	t.Parallel()
	l := start(t, context.Background(), testChannels)
	pass(t, l.client, l.server, data(sendDataRequest, 1003, clientInfo(0x80)...))
	pass(t, l.server, l.client, []byte{0, 6, 0x00, 1, 0, 9})
	require.NoError(t, l.client.Close())
	require.NoError(t, <-l.done)
}
