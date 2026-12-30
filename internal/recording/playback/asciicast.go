// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package playback

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/convert"
	"github.com/paktek123/hadd/internal/bsr/kms"
	"github.com/paktek123/hadd/internal/bsr/ssh"
	"github.com/paktek123/hadd/internal/storage"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
)

// ErrNoTerminal is returned for a recording with no shell or exec channel.
var ErrNoTerminal = errors.New("playback: the recording has no terminal output")

// Unwrapper returns the callback that unwraps the keys of the recording of
// sessionId with the bsr KMS. Keys made for another session are refused.
func Unwrapper(ctx context.Context, bsrWrapper wrapping.Wrapper, sessionId string) kms.KeyUnwrapCallbackFunc {
	return func(w kms.WrappedKeys) (kms.UnwrappedKeys, error) {
		if w.WrappedBsrKey.GetKeyId() != sessionId || w.WrappedPrivKey.GetKeyId() != sessionId {
			return kms.UnwrappedKeys{}, errors.New("playback: the recording keys are those of another session")
		}
		keys := &kms.Keys{WrappedBsrKey: w.WrappedBsrKey, WrappedPrivKey: w.WrappedPrivKey}
		if _, err := keys.UnwrapBsrKey(ctx, bsrWrapper); err != nil {
			return kms.UnwrappedKeys{}, err
		}
		if _, err := keys.UnwrapPrivKey(ctx, bsrWrapper); err != nil {
			return kms.UnwrappedKeys{}, err
		}
		return kms.UnwrappedKeys{BsrKey: keys.BsrKey, PrivKey: keys.PrivKey}, nil
	}
}

// channel is a shell or exec channel of a recording.
type channel struct {
	connectionId, id string
	start            time.Time
}

// Asciicast writes to w the output of every shell and exec channel of the ssh
// session recorded under sessionId, as one asciicast in time order. Everything
// it reads is checked against the recording's signed checksums, and nothing is
// written to w when a check fails.
func Asciicast(ctx context.Context, f storage.FS, sessionId string, unwrap kms.KeyUnwrapCallbackFunc, w io.Writer) (retErr error) {
	const op = "playback.Asciicast"
	session, err := bsr.OpenSession(ctx, sessionId, f, unwrap)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	defer func() { _ = session.Close(ctx) }()
	if session.Meta.Id != sessionId || session.Meta.Protocol != ssh.Protocol {
		return fmt.Errorf("%s: not the ssh recording of this session", op)
	}

	channels, err := terminalChannels(ctx, session)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if len(channels) == 0 {
		return ErrNoTerminal
	}

	casts := make([]*cast, 0, len(channels))
	defer func() {
		for _, c := range casts {
			c.file.Close()
		}
	}()
	for _, ch := range channels {
		c, err := convertChannel(ctx, session, ch)
		if err != nil {
			return fmt.Errorf("%s: %w", op, err)
		}
		c.offset = ch.start.Sub(channels[0].start).Seconds()
		casts = append(casts, c)
	}
	if len(casts) == 1 {
		_, err := io.Copy(w, casts[0].file.r)
		return err
	}
	return merge(casts, w)
}

// terminalChannels returns the shell and exec channels, earliest first.
func terminalChannels(ctx context.Context, session *bsr.Session) ([]channel, error) {
	var out []channel
	for _, connectionId := range session.ConnectionIds() {
		conn, err := session.OpenConnection(ctx, connectionId)
		if err != nil {
			return nil, err
		}
		for _, id := range conn.ChannelIds() {
			ch, err := conn.OpenChannel(ctx, id)
			if err != nil {
				_ = conn.Close(ctx)
				return nil, err
			}
			if s, ok := ch.Summary.(*ssh.ChannelSummary); ok && s.ChannelSummary != nil &&
				(s.SessionProgram == ssh.Shell || s.SessionProgram == ssh.Exec) {
				out = append(out, channel{connectionId: connectionId, id: id, start: s.ChannelSummary.StartTime})
			}
			_ = ch.Close(ctx)
		}
		_ = conn.Close(ctx)
	}
	slices.SortStableFunc(out, func(a, b channel) int { return a.start.Compare(b.start) })
	return out, nil
}

// cast is the asciicast of one channel, in an unlinked file.
type cast struct {
	file   *tempFile
	offset float64 // seconds after the first channel started
}

func convertChannel(ctx context.Context, session *bsr.Session, ch channel) (*cast, error) {
	tmp, err := newTempFile()
	if err != nil {
		return nil, err
	}
	r, err := convert.ToAsciicast(ctx, session, tmp, ch.connectionId, convert.WithChannelId(ch.id))
	if err != nil {
		tmp.Close()
		return nil, err
	}
	tmp.r = r
	return &cast{file: tmp}, nil
}

type header struct {
	Version   int             `json:"version"`
	Width     uint32          `json:"width"`
	Height    uint32          `json:"height"`
	Timestamp int64           `json:"timestamp"`
	Env       json.RawMessage `json:"env"`
}

type event struct {
	at   float64
	rest []json.RawMessage
}

// merge writes the events of several casts as one, in time order, under the
// first header, sized to the largest terminal.
func merge(casts []*cast, w io.Writer) error {
	var out header
	var events []event
	for i, c := range casts {
		dec := json.NewDecoder(bufio.NewReader(c.file.r))
		var h header
		if err := dec.Decode(&h); err != nil {
			return err
		}
		if i == 0 {
			out = h
		}
		out.Width, out.Height = max(out.Width, h.Width), max(out.Height, h.Height)
		for {
			var line []json.RawMessage
			err := dec.Decode(&line)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return err
			}
			if len(line) != 3 {
				return errors.New("playback: malformed asciicast event")
			}
			var at float64
			if err := json.Unmarshal(line[0], &at); err != nil {
				return err
			}
			events = append(events, event{at: at + c.offset, rest: line[1:]})
		}
	}
	slices.SortStableFunc(events, func(a, b event) int { return cmp.Compare(a.at, b.at) })
	enc := json.NewEncoder(w)
	if err := enc.Encode(out); err != nil {
		return err
	}
	for _, e := range events {
		if err := enc.Encode([]any{e.at, e.rest[0], e.rest[1]}); err != nil {
			return err
		}
	}
	return nil
}

// tempFile is a storage.TempFile with no name in the file system, so nothing
// of a recording stays on the disk.
type tempFile struct {
	*os.File
	r io.Reader
}

func newTempFile() (*tempFile, error) {
	f, err := os.CreateTemp("", "hadd-playback-*")
	if err != nil {
		return nil, err
	}
	if err := os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, err
	}
	return &tempFile{File: f}, nil
}

// WriteAndClose completes storage.File. The converter does not use it.
func (f *tempFile) WriteAndClose(b []byte) (int, error) {
	n, err := f.Write(b)
	return n, errors.Join(err, f.Close())
}
