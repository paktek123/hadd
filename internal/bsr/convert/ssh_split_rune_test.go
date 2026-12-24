// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package convert

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/internal/fstest"
	"github.com/paktek123/hadd/internal/bsr/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A character cut in two by chunk boundaries must survive the conversion.
func Test_sshChannelToAsciicast_splitCharacter(t *testing.T) {
	ctx := context.Background()
	ts := time.Date(2023, time.March, 16, 10, 47, 3, 0, time.UTC)
	base := func(typ bsr.ChunkType) *bsr.BaseChunk {
		return &bsr.BaseChunk{Protocol: ssh.Protocol, Direction: bsr.Outbound, Timestamp: bsr.NewTimestamp(ts), Type: typ}
	}
	data := func(b []byte) bsr.Chunk {
		return &ssh.DataChunk{BaseChunk: base(ssh.DataChunkType), Data: b}
	}
	scanner := func(chunks ...bsr.Chunk) *bsr.ChunkScanner {
		buf, err := fstest.NewTempBuffer()
		require.NoError(t, err)
		buf.Write(bsr.Magic.Bytes())
		enc, err := bsr.NewChunkEncoder(ctx, buf, bsr.NoCompression, bsr.NoEncryption)
		require.NoError(t, err)
		all := []bsr.Chunk{&bsr.HeaderChunk{BaseChunk: base(bsr.ChunkHeader), Compression: bsr.NoCompression, Encryption: bsr.NoEncryption, SessionId: "sess_123456789"}}
		all = append(all, chunks...)
		all = append(all, &bsr.EndChunk{BaseChunk: base(bsr.ChunkEnd)})
		for _, c := range all {
			_, err := enc.Encode(ctx, c)
			require.NoError(t, err)
		}
		s, err := bsr.NewChunkScanner(ctx, bytes.NewBuffer(buf.Bytes()))
		require.NoError(t, err)
		return s
	}

	euro := []byte("€") // three bytes
	f, err := os.CreateTemp(t.TempDir(), "*.cast")
	require.NoError(t, err)
	r, err := sshChannelToAsciicast(ctx, scanner(), scanner(
		data(append([]byte("a"), euro[0])),
		data(euro[1:2]),
		data(append(append([]byte(nil), euro[2]), 'b')),
		data(euro[:2]), // the stream ends inside a character
	), f)
	require.NoError(t, err)
	got, err := io.ReadAll(r)
	require.NoError(t, err)

	lines := strings.Split(strings.TrimSpace(string(got)), "\n")[1:]
	require.Len(t, lines, 3)
	assert.Equal(t, `[0,"o","a"]`, lines[0])
	assert.Equal(t, `[0,"o","€b"]`, lines[1])
	// Decode first: Go versions differ on whether invalid bytes are written
	// as the character or as its escape.
	var last []any
	require.NoError(t, json.Unmarshal([]byte(lines[2]), &last))
	require.Len(t, last, 3)
	assert.Contains(t, last[2], "\ufffd")
}
