// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package tds

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMessage(t *testing.T) {
	var b bytes.Buffer
	payload := bytes.Repeat([]byte("x"), 1500)
	require.NoError(t, WriteMessage(&b, TypeSQLBatch, StatusResetConnection, payload, 512))
	m, err := ReadMessage(&b, len(payload))
	require.NoError(t, err)
	assert.Equal(t, &Message{Type: TypeSQLBatch, Status: StatusResetConnection, Payload: payload}, m)

	require.NoError(t, WriteMessage(&b, TypeSQLBatch, 0, payload, 512))
	_, err = ReadMessage(&b, len(payload)-1)
	assert.ErrorIs(t, err, ErrMalformed)

	for name, raw := range map[string][]byte{
		"length too small": {1, 1, 0, 4, 0, 0, 0, 0},
		"length too large": {1, 1, 0xff, 0xff, 0, 0, 0, 0},
		"ignored":          {1, 3, 0, 8, 0, 0, 0, 0},
		"empty unfinished": {1, 0, 0, 8, 0, 0, 0, 0},
		"type changes":     {1, 0, 0, 9, 0, 0, 0, 0, 'a', 3, 1, 0, 8, 0, 0, 0, 0},
	} {
		_, err := ReadMessage(bytes.NewReader(raw), 100)
		assert.ErrorIs(t, err, ErrMalformed, name)
	}
}

func TestParsePreLogin(t *testing.T) {
	for name, raw := range map[string][]byte{
		"empty":        {},
		"no end":       {1, 0, 5, 0, 0},
		"out of range": {1, 0, 6, 0, 9, 0xff},
		"twice":        {1, 0, 11, 0, 0, 1, 0, 11, 0, 0, 0xff},
	} {
		_, err := ParsePreLogin(raw)
		assert.ErrorIs(t, err, ErrMalformed, name)
	}
}

func TestParseLogin(t *testing.T) {
	base := &Login{TDSVersion: version74, PacketSize: 1 << 20, HostName: "h", AppName: "a", Database: "d", Flags2: 0x73}
	encoded, err := base.Encode("u", "p")
	require.NoError(t, err)
	got, err := ParseLogin(encoded)
	require.NoError(t, err)
	assert.Equal(t, MaxPacketSize, got.PacketSize)
	assert.Equal(t, "d", got.Database)
	assert.EqualValues(t, 0x03, got.Flags2, "the user type is not passed on")

	for name, change := range map[string]func([]byte){
		"old version":   func(b []byte) { binary.LittleEndian.PutUint32(b[4:], 0x71000001) },
		"big endian":    func(b []byte) { b[24] |= 1 },
		"integrated":    func(b []byte) { b[25] |= 0x80 },
		"new password":  func(b []byte) { b[27] |= 1 },
		"sspi":          func(b []byte) { b[80] = 1 },
		"database file": func(b []byte) { b[84] = 1 },
		"long sspi":     func(b []byte) { b[90] = 1 },
		"name past end": func(b []byte) { b[70] = 100 },
		"wrong length":  func(b []byte) { b[0]++ },
	} {
		b := bytes.Clone(encoded)
		change(b)
		_, err := ParseLogin(b)
		assert.ErrorIs(t, err, ErrMalformed, name)
	}
}

// Only binary XML and unknown collation handling of OptionFlags3 reach the
// server.
func TestLogin_EncodeFlags3(t *testing.T) {
	for name, tc := range map[string]struct{ set, want byte }{
		"change password":    {0x01, 0},
		"binary XML":         {0x02, 0x02},
		"user instance":      {0x04, 0},
		"unknown collations": {0x08, 0x08},
		"extension":          {0x10, 0},
		"reserved":           {0xe0, 0},
		"all":                {0xff, 0x0a},
	} {
		b, err := (&Login{TDSVersion: version74, PacketSize: DefaultPacketSize, Flags3: tc.set}).Encode("u", "p")
		require.NoError(t, err)
		assert.Equal(t, tc.want, b[27], name)
	}
}
