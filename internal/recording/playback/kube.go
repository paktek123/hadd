// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package playback

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/kms"
	"github.com/paktek123/hadd/internal/bsr/kube"
	"github.com/paktek123/hadd/internal/storage"
)

// Terminal size of a stream whose client never sent one, and the largest size
// a resize message can ask for.
const (
	defaultWidth  = 80
	defaultHeight = 24
	maxDimension  = 1000
)

// KubeAsciicast writes to w the output of every terminal stream (kubectl exec
// or attach with a terminal) of the kubernetes session recorded under
// sessionId, as one asciicast in time order. Streams without a terminal, such
// as kubectl cp, are left out: their bytes are not terminal output. What the
// user typed is never written. Everything read is checked against the
// recording's signed checksums, and nothing is written to w when a check
// fails.
func KubeAsciicast(ctx context.Context, f storage.FS, sessionId string, unwrap kms.KeyUnwrapCallbackFunc, w io.Writer) (retErr error) {
	const op = "playback.KubeAsciicast"
	session, err := bsr.OpenSession(ctx, sessionId, f, unwrap)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	defer func() { _ = session.Close(ctx) }()
	if session.Meta.Id != sessionId || session.Meta.Protocol != kube.Protocol {
		return fmt.Errorf("%s: not the kubernetes recording of this session", op)
	}

	var casts []*cast
	defer func() {
		for _, c := range casts {
			c.file.Close()
		}
	}()
	for _, connectionId := range session.ConnectionIds() {
		conn, err := session.OpenConnection(ctx, connectionId)
		if err != nil {
			return fmt.Errorf("%s: %w", op, err)
		}
		for _, id := range conn.ChannelIds() {
			c, start, err := kubeChannel(ctx, conn, id)
			if err != nil {
				_ = conn.Close(ctx)
				return fmt.Errorf("%s: %w", op, err)
			}
			if c != nil {
				c.offset = float64(start.UnixMicro()) / 1e6 // made relative below
				casts = append(casts, c)
			}
		}
		_ = conn.Close(ctx)
	}
	if len(casts) == 0 {
		return ErrNoTerminal
	}

	// merge takes the header of the first cast, so the earliest goes first.
	slices.SortStableFunc(casts, func(a, b *cast) int { return cmp.Compare(a.offset, b.offset) })
	earliest := casts[0].offset
	for _, c := range casts {
		c.offset -= earliest
	}
	return merge(casts, w)
}

// kubeChannel converts one recorded stream. It returns a nil cast for a stream
// without a terminal.
func kubeChannel(ctx context.Context, conn *bsr.Connection, id string) (_ *cast, start time.Time, retErr error) {
	ch, err := conn.OpenChannel(ctx, id)
	if err != nil {
		return nil, start, err
	}
	defer func() { _ = ch.Close(ctx) }()

	var tty, requested bool
	if err := walk(ctx, func() (*bsr.ChunkScanner, error) { return ch.OpenRequestScanner(ctx, bsr.Inbound) }, func(c *kube.Chunk) error {
		if c.GetType() != kube.ExecChunkType || requested {
			return errors.New("playback: unexpected request in a recorded stream")
		}
		var req struct {
			TTY bool `json:"tty"`
		}
		if err := json.Unmarshal(c.Data, &req); err != nil {
			return errors.New("playback: unreadable request in a recorded stream")
		}
		tty, requested = req.TTY, true
		return nil
	}); err != nil {
		return nil, start, err
	}
	if !requested {
		return nil, start, errors.New("playback: a recorded stream has no request")
	}
	if !tty {
		return nil, start, nil
	}

	h := header{Version: 2, Width: defaultWidth, Height: defaultHeight, Env: json.RawMessage(`{}`)}
	var sized bool
	if err := walk(ctx, func() (*bsr.ChunkScanner, error) { return ch.OpenMessageScanner(ctx, bsr.Inbound) }, func(c *kube.Chunk) error {
		if c.GetType() != kube.ResizeChunkType {
			return nil // typed input is not shown
		}
		var size struct{ Width, Height uint32 }
		if err := json.Unmarshal(c.Data, &size); err != nil || size.Width == 0 || size.Height == 0 {
			return nil // a size the server could not use either
		}
		size.Width, size.Height = min(size.Width, maxDimension), min(size.Height, maxDimension)
		if !sized {
			h.Width, h.Height, sized = size.Width, size.Height, true
		}
		h.Width, h.Height = max(h.Width, size.Width), max(h.Height, size.Height)
		return nil
	}); err != nil {
		return nil, start, err
	}

	var events []event
	// A message can end inside a character, so the incomplete tail waits for
	// the next one of the same stream.
	pending := map[bsr.ChunkType][]byte{}
	last := map[bsr.ChunkType]float64{}
	add := func(at float64, data []byte) error {
		if len(data) == 0 {
			return nil
		}
		text, err := json.Marshal(string(data))
		if err != nil {
			return err
		}
		events = append(events, event{at: at, rest: []json.RawMessage{json.RawMessage(`"o"`), text}})
		return nil
	}
	scanner, err := ch.OpenMessageScanner(ctx, bsr.Outbound)
	if err != nil {
		return nil, start, err
	}
	defer scanner.Close()
	if err := bsr.ChunkWalk(ctx, scanner, func(_ context.Context, c bsr.Chunk) error {
		if c.GetProtocol() != kube.Protocol {
			return errors.New("playback: unexpected protocol")
		}
		at := c.GetTimestamp().AsTime()
		switch c.GetType() {
		case bsr.ChunkHeader:
			if !start.IsZero() {
				return errors.New("playback: multiple header chunks")
			}
			start, h.Timestamp = at, at.Unix()
		case kube.DataChunkType, kube.StderrChunkType:
			k, ok := c.(*kube.Chunk)
			if !ok || start.IsZero() {
				return errors.New("playback: malformed recording")
			}
			data := append(pending[c.GetType()], k.Data...)
			n := completeRunes(data)
			pending[c.GetType()] = slices.Clone(data[n:])
			last[c.GetType()] = at.Sub(start).Seconds()
			return add(last[c.GetType()], data[:n])
		}
		return nil
	}); err != nil {
		return nil, start, err
	}
	if start.IsZero() {
		return nil, start, errors.New("playback: a recorded stream has no header")
	}
	for _, t := range []bsr.ChunkType{kube.DataChunkType, kube.StderrChunkType} {
		if err := add(last[t], pending[t]); err != nil {
			return nil, start, err
		}
	}
	// Standard output and error are recorded in one file in the order they
	// arrived, so events are already in time order.

	tmp, err := newTempFile()
	if err != nil {
		return nil, start, err
	}
	enc := json.NewEncoder(tmp)
	if err := enc.Encode(h); err != nil {
		tmp.Close()
		return nil, start, err
	}
	for _, e := range events {
		if err := enc.Encode([]any{e.at, e.rest[0], e.rest[1]}); err != nil {
			tmp.Close()
			return nil, start, err
		}
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		tmp.Close()
		return nil, start, err
	}
	tmp.r = tmp.File
	return &cast{file: tmp}, start, nil
}

// walk calls fn for every data chunk of the scanner that open returns.
func walk(ctx context.Context, open func() (*bsr.ChunkScanner, error), fn func(*kube.Chunk) error) error {
	scanner, err := open()
	if err != nil {
		return err
	}
	defer scanner.Close()
	return bsr.ChunkWalk(ctx, scanner, func(_ context.Context, c bsr.Chunk) error {
		if c.GetProtocol() != kube.Protocol {
			return errors.New("playback: unexpected protocol")
		}
		if k, ok := c.(*kube.Chunk); ok {
			return fn(k)
		}
		return nil // header and end chunks
	})
}

// completeRunes returns the length of the prefix of b that does not end in the
// middle of a UTF-8 character.
func completeRunes(b []byte) int {
	for i := len(b) - 1; i >= 0 && i > len(b)-utf8.UTFMax; i-- {
		if utf8.RuneStart(b[i]) {
			if utf8.FullRune(b[i:]) {
				break
			}
			return i
		}
	}
	return len(b)
}
