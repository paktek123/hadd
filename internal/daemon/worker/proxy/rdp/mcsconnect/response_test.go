// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package mcsconnect

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func serverCore(requested, flags uint32) []byte {
	data := binary.LittleEndian.AppendUint32(nil, 0x00080004)
	data = binary.LittleEndian.AppendUint32(data, requested)
	data = binary.LittleEndian.AppendUint32(data, flags)
	return block(scCore, data)
}

func serverNet(ids ...uint16) []byte {
	data := binary.LittleEndian.AppendUint16(nil, 1003)
	data = binary.LittleEndian.AppendUint16(data, uint16(len(ids)))
	for _, id := range ids {
		data = binary.LittleEndian.AppendUint16(data, id)
	}
	if len(ids)%2 == 1 {
		data = append(data, 0, 0)
	}
	return block(scNet, data)
}

// response builds a Connect Response as MS-RDPBCGR 4.1.4 lays it out, with the
// connect PDU length of 42 that servers send whatever follows.
func response(blocks ...[]byte) []byte {
	data := bytes.Join(blocks, nil)
	user := append(append([]byte(nil), t124...), 0x2a)
	user = append(append(user, createResponse...), perLen(len(data))...)
	user = append(user, data...)
	body := []byte{0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x03, 0x02, 0x01, 0x22}
	body = append(append(append(body, 0x04), berLen(len(user))...), user...)
	out := []byte{3, 0, 0, 0, 0x02, 0xf0, 0x80, 0x7f, 0x66}
	out = append(append(out, berLen(len(body))...), body...)
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
	return out
}

func TestRewriteResponse(t *testing.T) {
	t.Parallel()
	security := block(0x0c02, make([]byte, 8))
	got, err := RewriteResponse(response(serverCore(3, 0x0b), security, serverNet(1004)), 0x0b, []bool{false, true, false})
	require.NoError(t, err)
	assert.Equal(t, response(serverCore(0x0b, 0x03), security, serverNet(0xff00, 1004, 0xff02)), got.PDU)
	assert.Equal(t, []uint16{0xff00, 0xff02}, got.Refused)

	assert.Equal(t, uint16(1003), got.IOChannel)
	assert.Zero(t, got.MessageChannel)

	got, err = RewriteResponse(response(serverCore(3, 0), serverNet(), block(scMessageChannel, []byte{0xec, 0x03})), 1, nil)
	require.NoError(t, err)
	assert.Equal(t, uint16(1004), got.MessageChannel)

	got, err = RewriteResponse(response(serverCore(3, 0), serverNet()), 1, nil)
	require.NoError(t, err)
	assert.Equal(t, response(serverCore(1, 0), serverNet()), got.PDU)
	assert.Empty(t, got.Refused)
}

func TestRewriteResponse_Refused(t *testing.T) {
	t.Parallel()
	good := response(serverCore(3, 0), serverNet(1004))
	longer := append(append([]byte(nil), good...), 0)
	binary.BigEndian.PutUint16(longer[2:], uint16(len(longer)))
	for name, tc := range map[string]struct {
		pdu  []byte
		kept []bool
	}{
		"empty":                    {},
		"trailing bytes":           {pdu: longer, kept: []bool{true}},
		"fewer channels than kept": {pdu: good, kept: []bool{true, true}},
		"more channels than kept":  {pdu: good, kept: []bool{false}},
		"no network data":          {pdu: response(serverCore(3, 0))},
		"no core data":             {pdu: response(serverNet())},
		"repeated block":           {pdu: response(serverCore(3, 0), serverNet(), serverNet())},
		"server uses a refused id": {pdu: response(serverCore(3, 0), serverNet(0xff00)), kept: []bool{true}},
		"short message channel":    {pdu: response(serverCore(3, 0), serverNet(), block(scMessageChannel, nil))},
		"message channel zero":     {pdu: response(serverCore(3, 0), serverNet(), block(scMessageChannel, []byte{0, 0}))},
		"message channel refused":  {pdu: response(serverCore(3, 0), serverNet(), block(scMessageChannel, []byte{0, 0xff}))},
		"io channel zero":          {pdu: response(serverCore(3, 0), block(scNet, []byte{0, 0, 0, 0}))},
		"a request, not a reply":   {pdu: packet(core(1))},
	} {
		got, err := RewriteResponse(tc.pdu, 1, tc.kept)
		assert.ErrorIs(t, err, ErrMalformed, name)
		assert.Nil(t, got, name)
	}
}

func FuzzRewriteResponse(f *testing.F) {
	f.Add(response(serverCore(3, 0), serverNet(1004)), uint32(1), []byte{1, 0})
	f.Fuzz(func(t *testing.T, pdu []byte, protocols uint32, which []byte) {
		var kept []bool
		for _, b := range which {
			kept = append(kept, b != 0)
		}
		got, err := RewriteResponse(pdu, protocols, kept)
		if err == nil {
			assert.Equal(t, len(got.PDU), int(binary.BigEndian.Uint16(got.PDU[2:])))
		}
	})
}
