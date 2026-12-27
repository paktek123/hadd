// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package startup

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type conn struct {
	io.Reader
	out bytes.Buffer
}

func (c *conn) Write(p []byte) (int, error) { return c.out.Write(p) }

func message(code uint32, rest string) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(8+len(rest)))
	b = binary.BigEndian.AppendUint32(b, code)
	return append(b, rest...)
}

func TestRead(t *testing.T) {
	t.Parallel()
	in := append(message(codeSSL, ""), message(codeGSSEnc, "")...)
	in = append(in, message(codeProtocol30, "user\x00alice\x00database\x00app\x00DateStyle\x00ISO\x00\x00")...)
	c := &conn{Reader: bytes.NewReader(in)}
	got, err := Read(c)
	require.NoError(t, err)
	assert.Equal(t, "NN", c.out.String())
	assert.Equal(t, map[string]string{"database": "app", "datestyle": "ISO"}, got.Parameters)
	assert.Nil(t, got.Cancel)

	got, err = Read(&conn{Reader: bytes.NewReader(message(codeCancel, "\x00\x00\x00\x07\x00\x00\x00\x09"))})
	require.NoError(t, err)
	assert.Equal(t, &Cancel{ProcessID: 7, SecretKey: 9}, got.Cancel)
}

func TestRead_Refused(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		in   []byte
		want error
	}{
		"replication":   {message(codeProtocol30, "replication\x00true\x00\x00"), ErrRefused},
		"options":       {message(codeProtocol30, "options\x00-c x=y\x00\x00"), ErrRefused},
		"other version": {message(2<<16, ""), ErrRefused},
		"twice":         {message(codeProtocol30, "database\x00a\x00Database\x00b\x00\x00"), ErrMalformed},
		"ssl twice":     {append(message(codeSSL, ""), message(codeSSL, "")...), ErrMalformed},
		"unterminated":  {message(codeProtocol30, "database\x00a\x00"), ErrMalformed},
		"trailing":      {message(codeProtocol30, "\x00x"), ErrMalformed},
		"huge":          {binary.BigEndian.AppendUint32(nil, 1<<30), ErrMalformed},
		"short":         {[]byte{0, 0, 0, 4}, ErrMalformed},
		"empty":         {nil, ErrMalformed},
	} {
		_, err := Read(&conn{Reader: bytes.NewReader(tc.in)})
		assert.ErrorIs(t, err, tc.want, name)
	}
}

func FuzzRead(f *testing.F) {
	f.Add(message(codeProtocol30, "user\x00a\x00\x00"))
	f.Add(message(codeSSL, ""))
	f.Fuzz(func(t *testing.T, in []byte) {
		got, err := Read(&conn{Reader: bytes.NewReader(in)})
		if err == nil && got.Cancel == nil && got.Parameters == nil {
			t.Fatal("success without a request")
		}
	})
}
