// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"context"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChunkTypeAndLength(t *testing.T) {
	ctx := context.Background()
	ts := bsr.NewTimestamp(time.Now())

	tests := []struct {
		name    string
		t       bsr.ChunkType
		size    int
		wantErr bool
	}{
		{name: "data", t: DataChunkType, size: 1},
		{name: "largest", t: StderrChunkType, size: MaxPacketSize},
		{name: "too-large", t: DataChunkType, size: MaxPacketSize + 1, wantErr: true},
		{name: "unknown-type", t: "NOPE", size: 1, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := make([]byte, tt.size)
			c, err := NewChunk(ctx, tt.t, bsr.Inbound, ts, data)
			base, baseErr := bsr.NewBaseChunk(ctx, Protocol, bsr.Inbound, ts, tt.t)
			require.NoError(t, baseErr)
			d, decodeErr := DecodeChunk(ctx, base, data)
			if tt.wantErr {
				assert.ErrorIs(t, err, bsr.ErrInvalidParameter)
				assert.ErrorIs(t, decodeErr, bsr.ErrInvalidParameter)
				return
			}
			require.NoError(t, err)
			require.NoError(t, decodeErr)
			assert.Equal(t, data, c.Data)
			assert.NotNil(t, d)
		})
	}
}
