// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package channels

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func block(names ...string) []byte {
	b := []byte{0x03, 0xc0, 0, 0}
	b = binary.LittleEndian.AppendUint32(b, uint32(len(names)))
	for _, n := range names {
		var e [12]byte
		copy(e[:8], n)
		b = append(b, e[:]...)
	}
	binary.LittleEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

func TestFilter(t *testing.T) {
	t.Parallel()
	in := block("cliprdr", "RDPDR", "rail", "drdynvc")

	res, err := Filter(in)
	require.NoError(t, err)
	assert.Equal(t, block(), res.Block)
	assert.Equal(t, []bool{false, false, false, false}, res.Kept)
	assert.Equal(t, []string{"cliprdr", "rdpdr", "rail", "drdynvc"}, res.Removed)

	res, err = Filter(in, "RAIL")
	require.NoError(t, err)
	assert.Equal(t, block("rail"), res.Block)
	assert.Equal(t, []bool{false, false, true, false}, res.Kept)
	assert.Equal(t, block("cliprdr", "RDPDR", "rail", "drdynvc"), in, "input is not changed")

	short := block("rail")
	for name, bad := range map[string][]byte{
		"empty":           nil,
		"wrong type":      append([]byte{0x01}, block()[1:]...),
		"truncated":       short[:len(short)-1],
		"too many":        block(make([]string, 32)...),
		"no terminator":   block("12345678"),
		"empty name":      block(""),
		"control in name": block("a\x01"),
	} {
		_, err := Filter(bad)
		assert.ErrorIs(t, err, ErrMalformed, name)
	}
}

func FuzzFilter(f *testing.F) {
	f.Add(block("cliprdr", "rail"))
	f.Fuzz(func(t *testing.T, in []byte) {
		res, err := Filter(in, "rail")
		if err != nil {
			return
		}
		if _, err := Filter(res.Block, "rail"); err != nil {
			t.Fatal("output does not parse")
		}
	})
}
