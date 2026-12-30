// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package bsr

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChunkSealer(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	sealer := func(t *testing.T, k []byte, ids ...string) *ChunkSealer {
		t.Helper()
		s, err := newChunkSealer(k, ids[0], ids[1], ids[2], ids[3])
		require.NoError(t, err)
		return s
	}
	ids := []string{"sr_1", "cr_1", "chr_1", "messages-inbound.data"}
	data := []byte("typed by the user")

	w := sealer(t, key, ids...)
	first := w.seal("DATA", data)
	second := w.seal("DATA", data)
	assert.NotContains(t, string(first), string(data))
	assert.NotEqual(t, first, second)

	r := sealer(t, key, ids...)
	for _, c := range [][]byte{first, second} {
		got, err := r.open("DATA", c)
		require.NoError(t, err)
		assert.Equal(t, data, got)
	}

	refused := func(name string, s *ChunkSealer, typ ChunkType, c []byte) {
		t.Run(name, func(t *testing.T) {
			got, err := s.open(typ, c)
			assert.ErrorIs(t, err, ErrSealed)
			assert.Nil(t, got)
		})
	}
	refused("out of order", sealer(t, key, ids...), "DATA", second)
	refused("another chunk type", sealer(t, key, ids...), "EXEC", first)
	refused("another key", sealer(t, bytes.Repeat([]byte{8}, 32), ids...), "DATA", first)
	for i := range ids {
		other := append([]string(nil), ids...)
		other[i] += "x"
		refused("another "+other[i], sealer(t, key, other...), "DATA", first)
	}
	changed := bytes.Clone(first)
	changed[len(changed)-1] ^= 1
	refused("changed", sealer(t, key, ids...), "DATA", changed)
	refused("not sealed", sealer(t, key, ids...), "DATA", data)
	refused("empty", sealer(t, key, ids...), "DATA", nil)

	_, err := newChunkSealer(key[:16], ids[0], ids[1], ids[2], ids[3])
	assert.ErrorIs(t, err, ErrSealKey)
	_, err = newChunkSealer(nil, ids[0], ids[1], ids[2], ids[3])
	assert.ErrorIs(t, err, ErrSealKey)
}

func TestNewChunkEncoder_SealerGoesWithSealedEncryption(t *testing.T) {
	ctx := context.Background()
	s, err := newChunkSealer(bytes.Repeat([]byte{7}, 32), "sr_1", "cr_1", "chr_1", "messages-inbound.data")
	require.NoError(t, err)
	w := &discardWriter{}
	_, err = NewChunkEncoder(ctx, w, NoCompression, SealedEncryption)
	assert.ErrorIs(t, err, ErrInvalidParameter)
	_, err = NewChunkEncoder(ctx, w, NoCompression, NoEncryption, WithChunkSealer(s))
	assert.ErrorIs(t, err, ErrInvalidParameter)
}

type discardWriter struct{}

func (*discardWriter) Write(p []byte) (int, error)         { return len(p), nil }
func (*discardWriter) WriteAndClose(p []byte) (int, error) { return len(p), nil }
func (*discardWriter) Close() error                        { return nil }
