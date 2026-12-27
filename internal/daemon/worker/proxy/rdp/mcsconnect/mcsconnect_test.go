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

func block(kind uint16, data []byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, kind)
	b = binary.LittleEndian.AppendUint16(b, uint16(4+len(data)))
	return append(b, data...)
}

func core(protocol uint32) []byte {
	data := make([]byte, 212)
	binary.LittleEndian.PutUint32(data[208:], protocol)
	return block(csCore, data)
}

func network(names ...string) []byte {
	data := binary.LittleEndian.AppendUint32(nil, uint32(len(names)))
	for _, n := range names {
		entry := make([]byte, 12)
		copy(entry, n)
		data = append(data, entry...)
	}
	return block(csNet, data)
}

// packet builds a Connect Initial as MS-RDPBCGR 4.1.3 lays it out.
func packet(blocks ...[]byte) []byte {
	data := bytes.Join(blocks, nil)
	gcc := append(append([]byte(nil), createRequest...), perLen(len(data))...)
	gcc = append(gcc, data...)
	user := append(append([]byte(nil), t124...), perLen(len(gcc))...)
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

func TestRewrite(t *testing.T) {
	security := block(csSecurity, make([]byte, 8))
	multitransport := block(0xc00a, make([]byte, 4))
	in := packet(core(1), security, network("rdpdr", "cliprdr", "drdynvc"), multitransport)
	original := bytes.Clone(in)

	res, err := Rewrite(in, 2)
	require.NoError(t, err)
	assert.Equal(t, packet(core(2), security, network()), res.PDU)
	require.NotNil(t, res.Channels)
	assert.Equal(t, []bool{false, false, false}, res.Channels.Kept)
	assert.Equal(t, original, in, "the input must not change")

	res, err = Rewrite(in, 8, "cliprdr")
	require.NoError(t, err)
	assert.Equal(t, packet(core(8), security, network("cliprdr")), res.PDU)

	res, err = Rewrite(packet(core(1)), 2)
	require.NoError(t, err)
	assert.Nil(t, res.Channels)
	assert.Equal(t, packet(core(2)), res.PDU)
}

func TestRewrite_Refused(t *testing.T) {
	good := packet(core(1), network("rdpdr"))
	_, err := Rewrite(good, 2)
	require.NoError(t, err)

	for i := range len(good) {
		_, err := Rewrite(good[:i], 2)
		assert.ErrorIs(t, err, ErrMalformed, "truncated at %d", i)
	}
	short := block(csCore, make([]byte, 128))
	badNet := block(csNet, []byte{9, 0, 0, 0})
	for name, in := range map[string][]byte{
		"trailing bytes":    append(bytes.Clone(good), 0),
		"no core data":      packet(network("rdpdr")),
		"core too short":    packet(short),
		"two core blocks":   packet(core(1), core(1)),
		"two channel lists": packet(core(1), network(), network("cliprdr")),
		"bad channel list":  packet(core(1), badNet),
		"bad block length":  packet(core(1), []byte{0x02, 0xc0, 0x03, 0x00}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Rewrite(in, 2)
			assert.ErrorIs(t, err, ErrMalformed)
		})
	}
}

func FuzzRewrite(f *testing.F) {
	f.Add(packet(core(1), network("rdpdr", "cliprdr")))
	f.Add(packet(core(1), block(csSecurity, make([]byte, 8))))
	f.Fuzz(func(t *testing.T, in []byte) {
		res, err := Rewrite(in, 2)
		if err != nil {
			return
		}
		// What is accepted once stays accepted and does not change again.
		again, err := Rewrite(res.PDU, 2)
		require.NoError(t, err)
		require.Equal(t, res.PDU, again.PDU)
	})
}
