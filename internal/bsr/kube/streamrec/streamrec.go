// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package streamrec records the channel.k8s.io messages of one kubectl exec or
// attach WebSocket stream before they are relayed, and masks the output of a
// terminal (docs/rfc/kubernetes-recording.md, step 3).
//
// It is a library only: the worker does not use it yet, and
// enable_session_recording is still refused on kubernetes targets.
//
// It is fail-closed. Client and Server return the messages that may be
// forwarded, and only after they are recorded. After the first error every
// call returns it and forwards nothing, so the caller must end the session.
// Errors carry no stream data.
package streamrec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"

	"github.com/paktek123/hadd/internal/bsr"
	bkube "github.com/paktek123/hadd/internal/bsr/kube"
	"github.com/paktek123/hadd/internal/bsr/kube/recorder"
	"github.com/paktek123/hadd/internal/masking"
)

// The supported WebSocket subprotocols.
const (
	SubprotocolV4 = "v4.channel.k8s.io"
	SubprotocolV5 = "v5.channel.k8s.io"
)

// Channel numbers of channel.k8s.io.
const (
	chanStdin  = 0
	chanStdout = 1
	chanStderr = 2
	chanError  = 3
	chanResize = 4
	chanClose  = 255
)

const (
	maxMessage = 4 << 20
	maxResize  = 4 << 10
)

// ErrStream is returned once a message cannot be read, recorded or masked.
var ErrStream = errors.New("streamrec: stream cannot be recorded; end the session")

// Redactors builds the redactors of the output of a terminal. It is satisfied
// by *masking.Policy.
type Redactors interface {
	NewRedactor(w io.Writer, opt ...masking.Option) (*masking.Redactor, error)
}

// Config describes one stream. The request fields come from the request the
// worker is about to forward.
type Config struct {
	// Subprotocol is the one the API server selected.
	Subprotocol string
	// ChannelId identifies the stream in the recording.
	ChannelId string
	// Kind is "exec" or "attach".
	Kind      string
	Command   []string
	Container string
	TTY       bool
	// Masking is required when TTY is set. Streams without a terminal are
	// not masked, because masking would corrupt copied files. Leave it a nil
	// interface, not a typed nil pointer, when there is none.
	Masking Redactors
}

type execRequest struct {
	Command   []string `json:"command,omitempty"`
	Container string   `json:"container,omitempty"`
	TTY       bool     `json:"tty"`
}

type masker struct {
	out bytes.Buffer
	red *masking.Redactor
}

// Stream records one exec or attach stream. It is safe for concurrent use.
type Stream struct {
	v5  bool
	tty bool
	pol Redactors

	mu      sync.Mutex
	rec     *recorder.Stream
	maskers map[byte]*masker
	err     error
	closed  bool
}

// New starts the recording of a stream. It records the request before it
// returns, so nothing must be forwarded if it fails.
func New(ctx context.Context, r *recorder.Recorder, c Config) (*Stream, error) {
	if ctx == nil || r == nil || (c.Subprotocol != SubprotocolV4 && c.Subprotocol != SubprotocolV5) {
		return nil, ErrStream
	}
	s := &Stream{v5: c.Subprotocol == SubprotocolV5, tty: c.TTY, pol: c.Masking, maskers: map[byte]*masker{}}
	if c.TTY {
		// Prove masking works before anything is forwarded.
		for _, ch := range []byte{chanStdout, chanStderr} {
			if _, err := s.masker(ch); err != nil {
				return nil, ErrStream
			}
		}
	}
	req, err := json.Marshal(execRequest{Command: c.Command, Container: c.Container, TTY: c.TTY})
	if err != nil {
		return nil, ErrStream
	}
	if s.rec, err = r.Stream(c.ChannelId, c.Kind, req); err != nil {
		return nil, ErrStream
	}
	return s, nil
}

func (s *Stream) masker(ch byte) (*masker, error) {
	if m := s.maskers[ch]; m != nil {
		return m, nil
	}
	if s.pol == nil {
		return nil, ErrStream
	}
	m := &masker{}
	red, err := s.pol.NewRedactor(&m.out)
	if err != nil || red == nil {
		return nil, ErrStream
	}
	m.red = red
	s.maskers[ch] = m
	return m, nil
}

func (s *Stream) fail() ([][]byte, error) {
	s.err = ErrStream
	for _, m := range s.maskers {
		clear(m.out.Bytes())
		m.out.Reset()
	}
	s.maskers = map[byte]*masker{}
	return nil, s.err
}

func (s *Stream) usable(msg []byte) bool {
	return s.err == nil && !s.closed && len(msg) > 0 && len(msg) <= maxMessage
}

// Client takes one whole binary message from the client and returns the
// messages to forward to the API server.
func (s *Stream) Client(msg []byte) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.usable(msg) {
		return s.fail()
	}
	var t bsr.ChunkType
	switch {
	case msg[0] == chanStdin:
		t = bkube.DataChunkType
	case msg[0] == chanResize && len(msg) <= maxResize:
		t = bkube.ResizeChunkType
	case msg[0] == chanClose && s.v5 && len(msg) == 2:
		t = bkube.CloseChunkType
	default:
		return s.fail()
	}
	if err := s.rec.Write(t, bsr.Inbound, msg[1:]); err != nil {
		return s.fail()
	}
	return [][]byte{bytes.Clone(msg)}, nil
}

// Server takes one whole binary message from the API server and returns the
// messages to forward to the client. The output of a terminal is masked, so
// some of it may be held until a later call.
func (s *Stream) Server(msg []byte) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.usable(msg) {
		return s.fail()
	}
	ch, data := msg[0], msg[1:]
	var t bsr.ChunkType
	switch ch {
	case chanStdout:
		t = bkube.DataChunkType
	case chanStderr:
		t = bkube.StderrChunkType
	case chanError:
		t = bkube.StatusChunkType
	default:
		return s.fail()
	}
	if s.tty && (ch == chanStdout || ch == chanStderr) {
		m, err := s.masker(ch)
		if err != nil {
			return s.fail()
		}
		if _, err := m.red.Write(data); err != nil {
			return s.fail()
		}
		return s.take(ch, m)
	}
	var out [][]byte
	// The status ends the stream for kubectl, so held output goes first.
	if ch == chanError {
		var err error
		if out, err = s.flush(); err != nil {
			return nil, err
		}
	}
	if err := s.rec.Write(t, bsr.Outbound, data); err != nil {
		return s.fail()
	}
	return append(out, bytes.Clone(msg)), nil
}

// take records and returns what the masker of ch has released.
func (s *Stream) take(ch byte, m *masker) ([][]byte, error) {
	if m.out.Len() == 0 {
		return nil, nil
	}
	t := bkube.DataChunkType
	if ch == chanStderr {
		t = bkube.StderrChunkType
	}
	msg := append([]byte{ch}, m.out.Bytes()...)
	clear(m.out.Bytes())
	m.out.Reset()
	if err := s.rec.Write(t, bsr.Outbound, msg[1:]); err != nil {
		return s.fail()
	}
	return [][]byte{msg}, nil
}

// flush releases all held output.
func (s *Stream) flush() ([][]byte, error) {
	var out [][]byte
	for _, ch := range []byte{chanStdout, chanStderr} {
		m := s.maskers[ch]
		if m == nil {
			continue
		}
		delete(s.maskers, ch)
		if err := m.red.Close(); err != nil {
			return s.fail()
		}
		msgs, err := s.take(ch, m)
		if err != nil {
			return nil, err
		}
		out = append(out, msgs...)
	}
	return out, nil
}

// Close releases and records any held output, which it returns for the client,
// and finishes the recording of the stream. It is idempotent.
func (s *Stream) Close() ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, s.err
	}
	s.closed = true
	var out [][]byte
	if s.err == nil {
		out, _ = s.flush()
	}
	if err := s.rec.Close(); err != nil {
		s.err = ErrStream
	}
	if s.err != nil {
		return nil, s.err
	}
	return out, nil
}
