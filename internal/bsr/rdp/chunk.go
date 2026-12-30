// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package rdp is the BSR protocol of a recorded RDP session
// (docs/rfc/rdp-injection-recording.md). A chunk holds one TPKT or fast-path
// packet as it crossed the worker after the MCS connect exchange, undecoded and
// sealed with the key of the recording (bsr.SealedEncryption). A packet longer
// than MaxPacketSize is split over consecutive chunks. The BSR header and chunk
// framing are not encrypted. bsr.Inbound is client to server, bsr.Outbound is
// server to client.
//
// The packets carry keystrokes, including passwords typed in the session, so a
// recording is secret material.
package rdp

import (
	"context"
	"fmt"

	"github.com/paktek123/hadd/internal/bsr"
)

const (
	// Protocol identifies chunks recorded from RDP.
	Protocol bsr.Protocol = "BRDP"

	// DataChunkType is the chunk of one packet.
	DataChunkType bsr.ChunkType = "DATA"

	// MaxPacketSize is the largest packet of a chunk. The length fields of
	// both packet formats are at most 16 bits.
	MaxPacketSize = 1<<16 - 1
)

func init() {
	if err := bsr.RegisterChunkType(Protocol, DataChunkType, DecodeChunk); err != nil {
		panic(err)
	}
	if err := bsr.RegisterSummaryAllocFunc(Protocol, bsr.SessionContainer, bsr.AllocSessionSummary); err != nil {
		panic(err)
	}
	if err := bsr.RegisterSummaryAllocFunc(Protocol, bsr.ConnectionContainer, bsr.AllocConnectionSummary); err != nil {
		panic(err)
	}
}

// DataChunk holds the bytes of one packet, which the chunk file holds sealed.
type DataChunk struct {
	*bsr.BaseChunk
	Data []byte
}

// NewDataChunk makes the chunk of one packet. It refers to data, which the
// caller must not change before the chunk is encoded.
func NewDataChunk(ctx context.Context, d bsr.Direction, t *bsr.Timestamp, data []byte) (*DataChunk, error) {
	const op = "rdp.NewDataChunk"
	if len(data) == 0 || len(data) > MaxPacketSize {
		return nil, fmt.Errorf("%s: invalid packet length: %w", op, bsr.ErrInvalidParameter)
	}
	base, err := bsr.NewBaseChunk(ctx, Protocol, d, t, DataChunkType)
	if err != nil {
		return nil, fmt.Errorf("%s: unable to create base chunk: %w", op, err)
	}
	return &DataChunk{BaseChunk: base, Data: data}, nil
}

// MarshalData returns the packet.
func (c *DataChunk) MarshalData(context.Context) ([]byte, error) {
	return c.Data, nil
}

// DecodeChunk decodes an RDP chunk. A chunk of another protocol or type, or
// with no packet or one that is too long, is an error.
func DecodeChunk(_ context.Context, bc *bsr.BaseChunk, data []byte) (bsr.Chunk, error) {
	const op = "rdp.DecodeChunk"
	switch {
	case bc == nil:
		return nil, fmt.Errorf("%s: nil base chunk: %w", op, bsr.ErrInvalidParameter)
	case bc.Protocol != Protocol || bc.Type != DataChunkType:
		return nil, fmt.Errorf("%s: not an rdp data chunk: %w", op, bsr.ErrInvalidParameter)
	case len(data) == 0 || len(data) > MaxPacketSize:
		return nil, fmt.Errorf("%s: invalid packet length: %w", op, bsr.ErrInvalidParameter)
	}
	return &DataChunk{BaseChunk: bc, Data: data}, nil
}
