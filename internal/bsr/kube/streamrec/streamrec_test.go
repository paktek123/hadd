// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package streamrec

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/internal/fstest"
	"github.com/paktek123/hadd/internal/bsr/kms"
	bkube "github.com/paktek123/hadd/internal/bsr/kube"
	"github.com/paktek123/hadd/internal/bsr/kube/recorder"
	"github.com/paktek123/hadd/internal/masking"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	sessionId   = "s_1234567890"
	recordingId = "sr_1234567890"
	// The documented AWS example key, not a real one.
	fakeKey = "AKIAIOSFODNN7EXAMPLE"
)

type policy struct{}

func (policy) NewRedactor(w io.Writer, opt ...masking.Option) (*masking.Redactor, error) {
	return masking.New(w, opt...)
}

type env struct {
	fs   *fstest.MemFS
	keys *kms.Keys
	sess *bsr.Session
	rec  *recorder.Recorder
}

func newEnv(t *testing.T) env {
	t.Helper()
	ctx := context.Background()
	keys, err := kms.CreateKeys(ctx, kms.TestWrapper(t), sessionId)
	require.NoError(t, err)
	fs := &fstest.MemFS{}
	sess, err := bsr.NewSession(ctx, &bsr.SessionRecordingMeta{Id: recordingId, Protocol: bkube.Protocol},
		bsr.TestSessionMeta(sessionId), fs, keys, bsr.WithSupportsMultiplex(true))
	require.NoError(t, err)
	rec, err := recorder.NewRecorder(ctx, sess, "cr_1234567890")
	require.NoError(t, err)
	return env{fs: fs, keys: keys, sess: sess, rec: rec}
}

func config(tty bool) Config {
	c := Config{Subprotocol: SubprotocolV5, ChannelId: "chr_1234567890", Kind: "exec", Command: []string{"sh"}, TTY: tty}
	if tty {
		c.Masking = policy{}
	}
	return c
}

func msg(ch byte, s string) []byte { return append([]byte{ch}, s...) }

func join(msgs [][]byte, ch byte) (s string) {
	for _, m := range msgs {
		if m[0] == ch {
			s += string(m[1:])
		}
	}
	return s
}

func TestStream_RoundTripValidates(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	s, err := New(ctx, e.rec, config(false))
	require.NoError(t, err)
	for _, m := range [][]byte{msg(chanStdin, "ls\n"), msg(chanResize, `{"Width":80}`), msg(chanClose, "\x00")} {
		out, err := s.Client(m)
		require.NoError(t, err)
		assert.Equal(t, [][]byte{m}, out)
	}
	for _, m := range [][]byte{msg(chanStdout, fakeKey), msg(chanStderr, "e"), msg(chanError, "{}")} {
		out, err := s.Server(m)
		require.NoError(t, err)
		// A stream without a terminal is not changed.
		assert.Equal(t, [][]byte{m}, out)
	}
	tail, err := s.Close()
	require.NoError(t, err)
	assert.Empty(t, tail)
	require.NoError(t, e.rec.Close())
	require.NoError(t, e.sess.EncodeSummary(ctx, &bsr.BaseSessionSummary{
		Id: recordingId, ConnectionCount: 1, StartTime: time.Now(), EndTime: time.Now(),
	}))
	require.NoError(t, e.sess.Close(ctx))
	v, err := bsr.Validate(ctx, recordingId, e.fs, func(kms.WrappedKeys) (kms.UnwrappedKeys, error) {
		return kms.UnwrappedKeys{BsrKey: e.keys.BsrKey, PrivKey: e.keys.PrivKey}, nil
	})
	require.NoError(t, err)
	assert.True(t, v.Valid)
}

func TestStream_TerminalOutputIsMasked(t *testing.T) {
	e := newEnv(t)
	s, err := New(context.Background(), e.rec, config(true))
	require.NoError(t, err)
	var all [][]byte
	// The key is split over two messages.
	for _, m := range [][]byte{msg(chanStdout, "key "+fakeKey[:7]), msg(chanStdout, fakeKey[7:]+" end"), msg(chanError, "{}")} {
		out, err := s.Server(m)
		require.NoError(t, err)
		all = append(all, out...)
	}
	tail, err := s.Close()
	require.NoError(t, err)
	all = append(all, tail...)
	got := join(all, chanStdout)
	assert.NotContains(t, got, fakeKey)
	assert.Contains(t, got, "key ")
	assert.Contains(t, got, " end")
	// Held output comes before the status.
	assert.Equal(t, byte(chanError), all[len(all)-1][0])
}

func TestStream_FailsClosed(t *testing.T) {
	ctx := context.Background()
	tests := map[string]func(*Stream) ([][]byte, error){
		"empty":          func(s *Stream) ([][]byte, error) { return s.Client(nil) },
		"client channel": func(s *Stream) ([][]byte, error) { return s.Client(msg(chanStdout, "x")) },
		"server channel": func(s *Stream) ([][]byte, error) { return s.Server(msg(9, "x")) },
		"too large":      func(s *Stream) ([][]byte, error) { return s.Client(make([]byte, maxMessage+1)) },
	}
	for name, f := range tests {
		t.Run(name, func(t *testing.T) {
			s, err := New(ctx, newEnv(t).rec, config(false))
			require.NoError(t, err)
			out, err := f(s)
			assert.ErrorIs(t, err, ErrStream)
			assert.Empty(t, out)
			out, err = s.Client(msg(chanStdin, "x"))
			assert.ErrorIs(t, err, ErrStream)
			assert.Empty(t, out)
			_, err = s.Close()
			assert.ErrorIs(t, err, ErrStream)
		})
	}
	t.Run("terminal without masking", func(t *testing.T) {
		c := config(true)
		c.Masking = nil
		_, err := New(ctx, newEnv(t).rec, c)
		assert.ErrorIs(t, err, ErrStream)
	})
	t.Run("spdy", func(t *testing.T) {
		c := config(false)
		c.Subprotocol = "SPDY/3.1"
		_, err := New(ctx, newEnv(t).rec, c)
		assert.ErrorIs(t, err, ErrStream)
	})
	t.Run("v4 close", func(t *testing.T) {
		c := config(false)
		c.Subprotocol = SubprotocolV4
		s, err := New(ctx, newEnv(t).rec, c)
		require.NoError(t, err)
		_, err = s.Client(msg(chanClose, "\x00"))
		assert.ErrorIs(t, err, ErrStream)
	})
	t.Run("write after the recording closed", func(t *testing.T) {
		e := newEnv(t)
		s, err := New(ctx, e.rec, config(false))
		require.NoError(t, err)
		require.NoError(t, e.rec.Close())
		out, err := s.Client(msg(chanStdin, "x"))
		assert.ErrorIs(t, err, ErrStream)
		assert.Empty(t, out)
	})
}
