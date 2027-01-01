// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package recorder records the exec and attach streams of one client
// connection into a BSR connection container, one channel per stream. Chunk
// data is sealed with the key of the recording.
//
// It is a library only: nothing in the worker uses it yet.
//
// It is fail-closed: after the first write error on a stream every later call
// on that stream returns it, so the caller can end the session.
package recorder

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/kube"
	"github.com/paktek123/hadd/internal/storage"
)

var directions = []bsr.Direction{bsr.Inbound, bsr.Outbound}

var errClosed = errors.New("kube recorder: closed")

// Recorder records one client connection. It is safe for concurrent use.
type Recorder struct {
	ctx    context.Context
	sessId string
	connId string
	conn   *bsr.Connection
	start  time.Time

	mu      sync.Mutex
	streams []*Stream
	err     error
	closed  bool
}

// NewRecorder creates the connection container connectionId in session, which
// must have been created with bsr.WithSupportsMultiplex(true) and the key that
// seals chunks. The caller owns session and must close it after the Recorder.
func NewRecorder(ctx context.Context, session *bsr.Session, connectionId string) (*Recorder, error) {
	const op = "recorder.NewRecorder"
	if session == nil || session.Meta == nil || session.Meta.Protocol != kube.Protocol || connectionId == "" {
		return nil, fmt.Errorf("%s: missing kubernetes session or connection id: %w", op, bsr.ErrInvalidParameter)
	}
	if !session.CanSealChunks() {
		return nil, fmt.Errorf("%s: %w", op, bsr.ErrSealKey)
	}
	conn, err := session.NewConnection(ctx, &bsr.ConnectionRecordingMeta{Id: connectionId})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	return &Recorder{ctx: ctx, sessId: session.Meta.Id, connId: connectionId, conn: conn, start: time.Now()}, nil
}

type writer struct {
	enc *bsr.ChunkEncoder
}

// Stream records one exec or attach stream.
type Stream struct {
	r     *Recorder
	id    string
	kind  string
	ch    *bsr.Channel
	start time.Time

	mu       sync.Mutex
	messages map[bsr.Direction]*writer
	requests map[bsr.Direction]*writer
	up, down uint64
	err      error
	closed   bool
}

// Stream creates the channel container id. kind is "exec" or "attach".
// request is recorded before Stream returns.
func (r *Recorder) Stream(id, kind string, request []byte) (*Stream, error) {
	const op = "recorder.(Recorder).Stream"
	if id == "" || (kind != "exec" && kind != "attach") || len(request) == 0 || len(request) > kube.MaxPacketSize {
		return nil, fmt.Errorf("%s: invalid stream: %w", op, bsr.ErrInvalidParameter)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, errClosed
	}
	if r.err != nil {
		return nil, r.err
	}
	s, err := r.newStream(id, kind)
	if err == nil {
		r.streams = append(r.streams, s)
		err = s.write(s.requests[bsr.Inbound], kube.ExecChunkType, bsr.Inbound, request)
	}
	if err != nil {
		r.err = fmt.Errorf("%s: %w", op, err)
		return nil, r.err
	}
	return s, nil
}

func (r *Recorder) newStream(id, kind string) (_ *Stream, retErr error) {
	ch, err := r.conn.NewChannel(r.ctx, &bsr.ChannelRecordingMeta{Id: id, Type: kind})
	if err != nil {
		return nil, err
	}
	s := &Stream{
		r: r, id: id, kind: kind, ch: ch, start: time.Now(),
		messages: map[bsr.Direction]*writer{}, requests: map[bsr.Direction]*writer{},
	}
	var opened []storage.Writer
	defer func() {
		if retErr == nil {
			return
		}
		// Best effort: the stream is not tracked, so Close will not do it.
		for _, w := range opened {
			_, _ = w.WriteAndClose(nil)
		}
		_ = ch.Close(r.ctx)
	}()
	for _, d := range directions {
		mw, err := ch.NewMessagesWriter(r.ctx, d)
		if err != nil {
			return nil, err
		}
		opened = append(opened, mw)
		ms, err := ch.MessagesSealer(d)
		if err != nil {
			return nil, err
		}
		if s.messages[d], err = s.open(mw, d, ms); err != nil {
			return nil, err
		}
		rw, err := ch.NewRequestsWriter(r.ctx, d)
		if err != nil {
			return nil, err
		}
		opened = append(opened, rw)
		rs, err := ch.RequestsSealer(d)
		if err != nil {
			return nil, err
		}
		if s.requests[d], err = s.open(rw, d, rs); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// open writes the BSR magic and header chunk to w.
func (s *Stream) open(w storage.Writer, d bsr.Direction, sealer *bsr.ChunkSealer) (*writer, error) {
	ctx := s.r.ctx
	if _, err := w.Write(bsr.Magic.Bytes()); err != nil {
		return nil, err
	}
	enc, err := bsr.NewChunkEncoder(ctx, w, bsr.NoCompression, bsr.SealedEncryption, bsr.WithChunkSealer(sealer))
	if err != nil {
		return nil, err
	}
	h, err := bsr.NewHeader(ctx, kube.Protocol, d, bsr.NewTimestamp(time.Now()), bsr.NoCompression, bsr.SealedEncryption, s.r.sessId)
	if err != nil {
		return nil, err
	}
	if _, err := enc.Encode(ctx, h); err != nil {
		return nil, err
	}
	return &writer{enc: enc}, nil
}

func (s *Stream) write(w *writer, t bsr.ChunkType, d bsr.Direction, data []byte) error {
	for {
		n := min(len(data), kube.MaxPacketSize)
		c, err := kube.NewChunk(s.r.ctx, t, d, bsr.NewTimestamp(time.Now()), data[:n])
		if err != nil {
			return err
		}
		if _, err := w.enc.Encode(s.r.ctx, c); err != nil {
			return err
		}
		if data = data[n:]; len(data) == 0 {
			return nil
		}
	}
}

// Write records the data of one message travelling in direction d.
func (s *Stream) Write(t bsr.ChunkType, d bsr.Direction, data []byte) error {
	const op = "recorder.(Stream).Write"
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.err != nil:
		return s.err
	case s.closed:
		return errClosed
	case !bsr.ValidDirection(d) || t == kube.ExecChunkType:
		return fmt.Errorf("%s: invalid direction or type: %w", op, bsr.ErrInvalidParameter)
	}
	if err := s.write(s.messages[d], t, d, data); err != nil {
		s.err = fmt.Errorf("%s: %w", op, err)
		return s.err
	}
	if d == bsr.Inbound {
		s.up += uint64(len(data))
	} else {
		s.down += uint64(len(data))
	}
	return nil
}

// Close writes the end chunks and the channel summary. It is idempotent and
// returns the first error seen.
func (s *Stream) Close() error {
	const op = "recorder.(Stream).Close"
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.err
	}
	s.closed = true
	fail := func(err error) {
		if err != nil && s.err == nil {
			s.err = fmt.Errorf("%s: %w", op, err)
		}
	}
	ctx := s.r.ctx
	for _, set := range []map[bsr.Direction]*writer{s.messages, s.requests} {
		for _, d := range directions {
			end, err := bsr.NewEnd(ctx, kube.Protocol, d, bsr.NewTimestamp(time.Now()))
			if err == nil {
				_, err = set[d].enc.Encode(ctx, end) // closes the file
			}
			fail(err)
		}
	}
	sum := &bsr.BaseChannelSummary{
		Id: s.id, ConnectionRecordingId: s.r.connId, ChannelType: s.kind,
		StartTime: s.start, EndTime: time.Now(), BytesUp: s.up, BytesDown: s.down,
	}
	fail(s.ch.EncodeSummary(ctx, sum))
	fail(s.ch.Close(ctx))
	return s.err
}

// Close closes every stream, writes the connection summary and closes the
// connection container. It is idempotent and returns the first error seen.
func (r *Recorder) Close() error {
	const op = "recorder.(Recorder).Close"
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return r.err
	}
	r.closed = true
	fail := func(err error) {
		if err != nil && r.err == nil {
			r.err = fmt.Errorf("%s: %w", op, err)
		}
	}
	sum := &bsr.BaseConnectionSummary{Id: r.connId, StartTime: r.start, ChannelCount: uint64(len(r.streams))}
	for _, s := range r.streams {
		fail(s.Close())
		sum.BytesUp += s.up
		sum.BytesDown += s.down
	}
	sum.EndTime = time.Now()
	if r.err != nil {
		sum.Errors = bsr.SummaryError{Message: r.err.Error()}
	}
	fail(r.conn.EncodeSummary(r.ctx, sum))
	fail(r.conn.Close(r.ctx))
	return r.err
}
