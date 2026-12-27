// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package negotiation

import (
	"bytes"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func request(data ...[]byte) []byte {
	var b bytes.Buffer
	_ = writePDU(&b, codeRequest, 0, 0x0102, bytes.Join(data, nil))
	return b.Bytes()
}

func TestReadRequest(t *testing.T) {
	t.Parallel()
	req, err := ReadRequest(bytes.NewReader(request([]byte("Cookie: mstshash=u\r\n"), negotiation(typeRequest, 3))))
	require.NoError(t, err)
	assert.Equal(t, ProtocolSSL|ProtocolHybrid, req.Protocols)

	var out bytes.Buffer
	require.NoError(t, req.Select(&out, ProtocolSSL))
	assert.Equal(t, []byte{3, 0, 0, 19, 14, 0xd0, 0x01, 0x02, 0x12, 0x34, 0, 2, 0, 8, 0, 1, 0, 0, 0}, out.Bytes())

	out.Reset()
	req.Protocols = ProtocolSSL
	assert.ErrorIs(t, req.Select(&out, ProtocolHybrid), ErrRefused)
	assert.Equal(t, []byte{3, 0, 8, 0, 5, 0, 0, 0}, out.Bytes()[11:])
	assert.ErrorIs(t, req.Select(io.Discard, 0), ErrRefused)

	for name, tc := range map[string]struct {
		in   []byte
		want error
	}{
		"standard security": {request(), ErrRefused},
		"cookie only":       {request([]byte("Cookie: x\r\n")), ErrRefused},
		"open cookie":       {request([]byte("Cookie: x")), ErrMalformed},
		"trailing":          {request(negotiation(typeRequest, 1), []byte{0}), ErrMalformed},
		"wrong code":        {[]byte{3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 0, 0}, ErrMalformed},
		"huge":              {[]byte{3, 0, 0xff, 0xff}, ErrMalformed},
		"not tpkt":          {[]byte{0x16, 3, 1, 0}, ErrMalformed},
		"empty":             {nil, ErrMalformed},
	} {
		_, err := ReadRequest(bytes.NewReader(tc.in))
		assert.ErrorIs(t, err, tc.want, name)
	}
}

type server struct {
	io.Reader
	sent bytes.Buffer
}

func (s *server) Write(p []byte) (int, error) { return s.sent.Write(p) }

func confirm(data []byte) *server {
	var b bytes.Buffer
	_ = writePDU(&b, codeConfirm, 0, 0x1234, data)
	return &server{Reader: &b}
}

func TestConnect(t *testing.T) {
	t.Parallel()
	s := confirm(negotiation(typeResponse, ProtocolHybrid))
	require.NoError(t, Connect(s))
	req, err := ReadRequest(&s.sent)
	require.NoError(t, err)
	assert.Equal(t, ProtocolSSL|ProtocolHybrid, req.Protocols)

	assert.ErrorIs(t, Connect(confirm(negotiation(typeResponse, ProtocolSSL))), ErrRefused)
	assert.ErrorIs(t, Connect(confirm(negotiation(typeResponse, 0))), ErrRefused)
	assert.ErrorIs(t, Connect(confirm(negotiation(typeFailure, 2))), ErrRefused)
	assert.ErrorIs(t, Connect(confirm(nil)), ErrRefused)
	assert.ErrorIs(t, Connect(confirm([]byte{2})), ErrMalformed)
}

func FuzzReadRequest(f *testing.F) {
	f.Add(request(negotiation(typeRequest, 3)))
	f.Fuzz(func(t *testing.T, in []byte) {
		_, _ = ReadRequest(bytes.NewReader(in))
	})
}
