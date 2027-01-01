// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package kube is the BSR protocol of a recorded kubectl exec or attach stream
// (docs/rfc/kubernetes-recording.md). A chunk holds the payload of one
// channel.k8s.io message, without its channel number, which the chunk type
// names. The request chunk holds the command, container and terminal flag.
// Chunk data is sealed with the key of the recording (bsr.SealedEncryption).
//
// A recording holds what the user typed and the command line, which can carry
// passwords, so it is secret material.
package kube

import (
	"context"
	"fmt"

	"github.com/paktek123/hadd/internal/bsr"
)

// Protocol identifies chunks recorded from Kubernetes streams.
const Protocol bsr.Protocol = "BKUB"

const (
	// DataChunkType is standard input (inbound) or standard output (outbound).
	DataChunkType bsr.ChunkType = "DATA"
	// StderrChunkType is standard error.
	StderrChunkType bsr.ChunkType = "SERR"
	// StatusChunkType is the error channel, which carries the exit status.
	StatusChunkType bsr.ChunkType = "STAT"
	// ResizeChunkType is a terminal size change.
	ResizeChunkType bsr.ChunkType = "RSIZ"
	// CloseChunkType is the close of one stream (v5 only).
	CloseChunkType bsr.ChunkType = "CLSE"
	// ExecChunkType is the request that opened the stream, as JSON.
	ExecChunkType bsr.ChunkType = "EXEC"
)

// MaxPacketSize is the largest data of one chunk. Longer data is split.
const MaxPacketSize = 256 * 1024

var chunkTypes = []bsr.ChunkType{
	DataChunkType, StderrChunkType, StatusChunkType, ResizeChunkType, CloseChunkType, ExecChunkType,
}

func init() {
	for _, t := range chunkTypes {
		if err := bsr.RegisterChunkType(Protocol, t, DecodeChunk); err != nil {
			panic(err)
		}
	}
	for c, f := range map[bsr.ContainerType]bsr.SummaryAllocFunc{
		bsr.SessionContainer:    bsr.AllocSessionSummary,
		bsr.ConnectionContainer: bsr.AllocConnectionSummary,
		bsr.ChannelContainer:    bsr.AllocChannelSummary,
	} {
		if err := bsr.RegisterSummaryAllocFunc(Protocol, c, f); err != nil {
			panic(err)
		}
	}
}

// Chunk is one recorded message.
type Chunk struct {
	*bsr.BaseChunk
	Data []byte
}

func validType(t bsr.ChunkType) bool {
	for _, c := range chunkTypes {
		if c == t {
			return true
		}
	}
	return false
}

// NewChunk makes a chunk of type t. It refers to data, which the caller must
// not change before the chunk is encoded.
func NewChunk(ctx context.Context, t bsr.ChunkType, d bsr.Direction, ts *bsr.Timestamp, data []byte) (*Chunk, error) {
	const op = "kube.NewChunk"
	if !validType(t) || len(data) > MaxPacketSize {
		return nil, fmt.Errorf("%s: invalid type or length: %w", op, bsr.ErrInvalidParameter)
	}
	base, err := bsr.NewBaseChunk(ctx, Protocol, d, ts, t)
	if err != nil {
		return nil, fmt.Errorf("%s: unable to create base chunk: %w", op, err)
	}
	return &Chunk{BaseChunk: base, Data: data}, nil
}

// MarshalData returns the data of the chunk.
func (c *Chunk) MarshalData(context.Context) ([]byte, error) { return c.Data, nil }

// DecodeChunk decodes a Kubernetes chunk.
func DecodeChunk(_ context.Context, bc *bsr.BaseChunk, data []byte) (bsr.Chunk, error) {
	const op = "kube.DecodeChunk"
	switch {
	case bc == nil:
		return nil, fmt.Errorf("%s: nil base chunk: %w", op, bsr.ErrInvalidParameter)
	case bc.Protocol != Protocol || !validType(bc.Type) || len(data) > MaxPacketSize:
		return nil, fmt.Errorf("%s: not a kubernetes chunk: %w", op, bsr.ErrInvalidParameter)
	}
	return &Chunk{BaseChunk: bc, Data: data}, nil
}
