// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package recorder records the packets of one RDP connection into a BSR
// (Boundary Session Recording) connection container with internal/bsr/rdp. The
// packet bytes are sealed with the key of the recording (bsr.SealedEncryption)
// before they are written anywhere.
//
// The recorder is fail-closed: after the first error every later Capture
// returns it, so the relay ends the session rather than go on unrecorded.
package recorder

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/rdp"
	"github.com/paktek123/hadd/internal/storage"
)

var directions = []bsr.Direction{bsr.Inbound, bsr.Outbound}

var errClosed = errors.New("rdp recorder: closed")

// stream is the messages file of one direction.
type stream struct {
	mu     sync.Mutex
	enc    *bsr.ChunkEncoder
	bytes  uint64
	closed bool
}

// Recorder records one RDP connection. It is safe for concurrent use.
type Recorder struct {
	ctx     context.Context
	now     func() time.Time
	sessId  string
	connId  string
	conn    *bsr.Connection
	start   time.Time
	streams map[bsr.Direction]*stream

	mu  sync.Mutex
	err error

	closeOnce sync.Once
}

// NewRecorder creates the connection container connectionId in session, with
// the messages file and header chunk of each direction. A session without the
// key to seal them is refused. The caller owns session and must close it after
// the Recorder. ctx is used for every later write.
func NewRecorder(ctx context.Context, session *bsr.Session, connectionId string) (*Recorder, error) {
	const op = "recorder.NewRecorder"
	if session == nil || session.Meta == nil || session.Meta.Protocol != rdp.Protocol || connectionId == "" {
		return nil, fmt.Errorf("%s: missing rdp session or connection id: %w", op, bsr.ErrInvalidParameter)
	}
	if !session.CanSealChunks() {
		return nil, fmt.Errorf("%s: %w", op, bsr.ErrSealKey)
	}
	conn, err := session.NewConnection(ctx, &bsr.ConnectionRecordingMeta{Id: connectionId})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	r := &Recorder{
		ctx: ctx, now: time.Now, sessId: session.Meta.Id, connId: connectionId,
		conn: conn, start: time.Now(), streams: map[bsr.Direction]*stream{},
	}
	for _, d := range directions {
		s, err := r.newStream(d)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", op, err)
		}
		r.streams[d] = s
	}
	return r, nil
}

func (r *Recorder) newStream(d bsr.Direction) (*stream, error) {
	sealer, err := r.conn.MessagesSealer(d)
	if err != nil {
		return nil, err
	}
	w, err := r.conn.NewMessagesWriter(r.ctx, d)
	if err != nil {
		return nil, err
	}
	sw, ok := w.(storage.Writer)
	if !ok {
		return nil, fmt.Errorf("messages writer can not be closed: %w", bsr.ErrNotSupported)
	}
	if _, err := sw.Write(bsr.Magic.Bytes()); err != nil {
		return nil, err
	}
	enc, err := bsr.NewChunkEncoder(r.ctx, sw, bsr.NoCompression, bsr.SealedEncryption, bsr.WithChunkSealer(sealer))
	if err != nil {
		return nil, err
	}
	h, err := bsr.NewHeader(r.ctx, rdp.Protocol, d, bsr.NewTimestamp(r.now()), bsr.NoCompression, bsr.SealedEncryption, r.sessId)
	if err != nil {
		return nil, err
	}
	if _, err := enc.Encode(r.ctx, h); err != nil {
		return nil, err
	}
	return &stream{enc: enc}, nil
}

func (r *Recorder) failed() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

func (r *Recorder) fail(err error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err == nil {
		r.err = err
	}
	return r.err
}

// Capture records one packet, sent by the client or by the server. It is a
// relay.Capture: it keeps no reference to packet.
func (r *Recorder) Capture(fromClient bool, packet []byte) error {
	const op = "recorder.(Recorder).Capture"
	d := bsr.Outbound
	if fromClient {
		d = bsr.Inbound
	}
	s := r.streams[d]
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := r.failed(); err != nil {
		return err
	}
	if s.closed {
		return errClosed
	}
	if len(packet) == 0 {
		return r.fail(fmt.Errorf("%s: empty packet: %w", op, bsr.ErrInvalidParameter))
	}
	for len(packet) > 0 {
		n := min(len(packet), rdp.MaxPacketSize)
		chunk, err := rdp.NewDataChunk(r.ctx, d, bsr.NewTimestamp(r.now()), packet[:n])
		if err != nil {
			return r.fail(fmt.Errorf("%s: %w", op, err))
		}
		if _, err := s.enc.Encode(r.ctx, chunk); err != nil {
			return r.fail(fmt.Errorf("%s: %w", op, err))
		}
		s.bytes += uint64(n)
		packet = packet[n:]
	}
	return nil
}

// Close writes the end chunks and the connection summary and closes the
// connection container. It is idempotent and returns the first error seen.
func (r *Recorder) Close() error {
	const op = "recorder.(Recorder).Close"
	r.closeOnce.Do(func() {
		sum := &bsr.BaseConnectionSummary{Id: r.connId, StartTime: r.start}
		for _, d := range directions {
			s := r.streams[d]
			s.mu.Lock()
			s.closed = true
			end, err := bsr.NewEnd(r.ctx, rdp.Protocol, d, bsr.NewTimestamp(r.now()))
			if err == nil {
				_, err = s.enc.Encode(r.ctx, end) // closes the file
			}
			if err != nil {
				_ = r.fail(fmt.Errorf("%s: %w", op, err))
			}
			if d == bsr.Inbound {
				sum.BytesUp = s.bytes
			} else {
				sum.BytesDown = s.bytes
			}
			s.mu.Unlock()
		}
		sum.EndTime = r.now()
		if err := r.failed(); err != nil {
			sum.Errors = bsr.SummaryError{Message: err.Error()}
		}
		if err := r.conn.EncodeSummary(r.ctx, sum); err != nil {
			_ = r.fail(fmt.Errorf("%s: %w", op, err))
		}
		if err := r.conn.Close(r.ctx); err != nil {
			_ = r.fail(fmt.Errorf("%s: %w", op, err))
		}
	})
	return r.failed()
}
