// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeMasker struct{ fail bool }

func (f fakeMasker) Value(b []byte) ([]byte, error) {
	if f.fail {
		return nil, errors.New("down")
	}
	return bytes.ReplaceAll(b, []byte("SECRET"), []byte("[X]")), nil
}

func (f fakeMasker) Flush() error { return nil }

func runMasked(m Masker, client, server []byte) ([]byte, error) {
	c := &side{Reader: bytes.NewReader(client)}
	s := &session{
		cfg: Config{
			SessionId: "s_1", ConnectionId: "sc_1", Mask: m,
			Audit: func(context.Context, queryaudit.Record) error { return nil },
		},
		client: c, server: &side{Reader: bytes.NewReader(server)}, statements: map[uint32]queryaudit.Record{},
	}
	err := s.run(context.Background())
	return c.out.Bytes(), err
}

func str(v ...string) []byte {
	var out []byte
	for _, s := range v {
		out = appendString(out, []byte(s))
	}
	return out
}

func columnDef(seq byte, name string, collation byte) []byte {
	b := str("def", "db", "t", "t", name, "c")
	b = append(b, 0x0c, collation, 0, 0, 1, 0, 0, 0xfd, 0, 0, 0, 0, 0)
	return pkt(seq, b...)
}

func result(name, value string, collation byte) []byte {
	row := append(str(value), 0xfb)
	return join(pkt(1, 2), columnDef(2, name, collation), columnDef(3, "n", 63), eofPacket(4, 0), pkt(5, row...), eofPacket(6, 0))
}

func TestRun_Masked(t *testing.T) {
	t.Parallel()
	client := join(cmd(0x03, "select 1"), cmd(0x03, "select 2"), cmd(0x01, ""))
	server := join(
		result("a SECRET", "the SECRET", 45),
		pkt(1, append([]byte{0xff, 0x26, 0x04, '#', '2', '3', '0', '0', '0'}, "Duplicate 'SECRET'"...)...),
	)
	got, err := runMasked(fakeMasker{}, client, server)
	require.NoError(t, err)
	assert.Equal(t, join(
		result("a [X]", "the [X]", 45),
		pkt(1, append([]byte{0xff, 0x26, 0x04, '#', '2', '3', '0', '0', '0'}, "Duplicate '[X]'"...)...),
	), got)
}

// A value longer than one length byte keeps a correct packet.
func TestRun_MaskedLongValue(t *testing.T) {
	t.Parallel()
	long := string(bytes.Repeat([]byte("x"), 300))
	server := result("n", long+"SECRET", 45)
	got, err := runMasked(fakeMasker{}, join(cmd(0x03, "select 1"), cmd(0x01, "")), server)
	require.NoError(t, err)
	assert.Equal(t, result("n", long+"[X]", 45), got)
}

// Nothing that can not be scanned reaches the client.
func TestRun_MaskedRefuses(t *testing.T) {
	t.Parallel()
	query := cmd(0x03, "select 1")
	for name, tt := range map[string]struct {
		m              Masker
		client, server []byte
	}{
		"utf16 column":   {fakeMasker{}, query, result("n", "S\x00E\x00", 54)},
		"ucs2 column":    {fakeMasker{}, query, result("n", "\x00S\x00E", 35)},
		"ucs2 error":     {fakeMasker{}, query, pkt(1, 0xff, 1, 0, '#', '4', '2', '0', '0', '0', 'S', 0, 'E', 0)},
		"masking failed": {fakeMasker{fail: true}, query, result("n", "SECRET", 45)},
		"prepare":        {fakeMasker{}, cmd(0x16, "select 1"), nil},
		"execute":        {fakeMasker{}, cmd(0x17, "\x07\x00\x00\x00\x00"), nil},
		"fetch":          {fakeMasker{}, cmd(0x1c, "\x07\x00\x00\x00\x01\x00\x00\x00"), nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := runMasked(tt.m, tt.client, tt.server)
			assert.Error(t, err)
			assert.NotContains(t, string(got), "SECRET")
			assert.NotContains(t, string(got), "S\x00E")
		})
	}
}
