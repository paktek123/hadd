// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rdp_test

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/rdp"
)

type buffer struct{ bytes.Buffer }

func (*buffer) Close() error { return nil }

func (b *buffer) WriteAndClose(p []byte) (int, error) { return b.Write(p) }

func TestDataChunkRoundTrip(t *testing.T) {
	ctx := context.Background()
	ts := bsr.NewTimestamp(time.Unix(1700000000, 5))
	var buf buffer
	enc, err := bsr.NewChunkEncoder(ctx, &buf, bsr.NoCompression, bsr.NoEncryption)
	require.NoError(t, err)
	chunk, err := rdp.NewDataChunk(ctx, bsr.Inbound, ts, []byte{3, 0, 0, 4})
	require.NoError(t, err)
	_, err = enc.Encode(ctx, chunk)
	require.NoError(t, err)

	dec, err := bsr.NewChunkDecoder(ctx, &buf)
	require.NoError(t, err)
	got, err := dec.Decode(ctx)
	require.NoError(t, err)
	data, ok := got.(*rdp.DataChunk)
	require.True(t, ok)
	assert.Equal(t, rdp.Protocol, data.GetProtocol())
	assert.Equal(t, bsr.Inbound, data.GetDirection())
	assert.Equal(t, []byte{3, 0, 0, 4}, data.Data)
	_, err = dec.Decode(ctx)
	assert.ErrorIs(t, err, io.EOF)
}

func TestInvalidChunks(t *testing.T) {
	ctx := context.Background()
	ts := bsr.NewTimestamp(time.Now())
	for _, data := range [][]byte{nil, make([]byte, rdp.MaxPacketSize+1)} {
		_, err := rdp.NewDataChunk(ctx, bsr.Inbound, ts, data)
		assert.ErrorIs(t, err, bsr.ErrInvalidParameter)
		base, err := bsr.NewBaseChunk(ctx, rdp.Protocol, bsr.Inbound, ts, rdp.DataChunkType)
		require.NoError(t, err)
		_, err = rdp.DecodeChunk(ctx, base, data)
		assert.ErrorIs(t, err, bsr.ErrInvalidParameter)
	}
	_, err := rdp.NewDataChunk(ctx, bsr.UnknownDirection, ts, []byte{1})
	assert.Error(t, err)
	other, err := bsr.NewBaseChunk(ctx, "BSSH", bsr.Inbound, ts, rdp.DataChunkType)
	require.NoError(t, err)
	_, err = rdp.DecodeChunk(ctx, other, []byte{1})
	assert.ErrorIs(t, err, bsr.ErrInvalidParameter)
	_, err = rdp.DecodeChunk(ctx, nil, []byte{1})
	assert.ErrorIs(t, err, bsr.ErrInvalidParameter)
}
