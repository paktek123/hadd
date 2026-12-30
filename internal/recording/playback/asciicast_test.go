// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package playback_test

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/kms"
	bssh "github.com/paktek123/hadd/internal/bsr/ssh"
	"github.com/paktek123/hadd/internal/bsr/ssh/recorder"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/bsrfs"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/scratch"
	"github.com/paktek123/hadd/internal/recording/playback"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gssh "golang.org/x/crypto/ssh"
)

const sessionId = "s_playback001"

// record writes a recording with one channel for each output, and returns the
// directory that stands for the bucket.
func record(t *testing.T, wrapper wrapping.Wrapper, outputs ...string) string {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	store, err := scratch.New(root, 1<<30)
	require.NoError(t, err)
	require.NoError(t, store.Reserve(sessionId, 1<<20))
	recording, err := bsrfs.New(store, sessionId)
	require.NoError(t, err)
	keys, err := kms.CreateKeys(ctx, wrapper, sessionId)
	require.NoError(t, err)
	session, err := bsr.NewSession(ctx, bsr.TestSessionRecordingMeta(sessionId, bssh.Protocol),
		bsr.TestSessionMeta(sessionId), recording, keys, bsr.WithSupportsMultiplex(true))
	require.NoError(t, err)
	rec, err := recorder.NewRecorder(ctx, session, "cr_playback001")
	require.NoError(t, err)
	for i, output := range outputs {
		ch, err := rec.Channel("session", "chr_playback00"+string(rune('1'+i)))
		require.NoError(t, err)
		require.NoError(t, ch.WriteRequest(bsr.Inbound, &gssh.Request{Type: "shell"}))
		require.NoError(t, ch.WriteData(bsr.Inbound, []byte("typed-input")))
		require.NoError(t, ch.WriteData(bsr.Outbound, []byte(output)))
	}
	require.NoError(t, rec.Close())
	require.NoError(t, session.EncodeSummary(ctx, &bsr.BaseSessionSummary{Id: sessionId, ConnectionCount: 1}))
	require.NoError(t, session.Close(ctx))
	var dir string
	require.NoError(t, filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && d.Name() == sessionId+".bsr" {
			dir = filepath.Dir(p)
		}
		return err
	}))
	require.NotEmpty(t, dir)
	return dir
}

// bucket serves the files under dir as the objects of a session.
func bucket(dir string) playback.Fetch {
	return func(_ context.Context, key string) (io.ReadCloser, error) {
		rel, ok := strings.CutPrefix(key, sessionId+"/")
		if !ok {
			return nil, fs.ErrNotExist
		}
		return os.Open(filepath.Join(dir, filepath.FromSlash(rel)))
	}
}

func convert(t *testing.T, dir string, wrapper wrapping.Wrapper) (string, error) {
	t.Helper()
	ctx := context.Background()
	var out bytes.Buffer
	err := playback.Asciicast(ctx, playback.NewFS(sessionId, bucket(dir)), sessionId,
		playback.Unwrapper(ctx, wrapper, sessionId), &out)
	return out.String(), err
}

func TestAsciicast(t *testing.T) {
	wrapper := kms.TestWrapper(t)

	t.Run("one channel", func(t *testing.T) {
		got, err := convert(t, record(t, wrapper, "first"), wrapper)
		require.NoError(t, err)
		assert.Contains(t, got, `"version":2`)
		assert.Contains(t, got, `"o","first"`)
		assert.NotContains(t, got, "typed-input")
	})

	t.Run("every terminal channel is kept, in time order", func(t *testing.T) {
		got, err := convert(t, record(t, wrapper, "first", "second"), wrapper)
		require.NoError(t, err)
		lines := strings.Split(strings.TrimSpace(got), "\n")
		require.Len(t, lines, 3, got)
		assert.Contains(t, lines[0], `"version":2`)
		assert.Contains(t, lines[1], `"o","first"`)
		assert.Contains(t, lines[2], `"o","second"`)
	})

	t.Run("no terminal channel", func(t *testing.T) {
		_, err := convert(t, record(t, wrapper), wrapper)
		assert.ErrorIs(t, err, playback.ErrNoTerminal)
	})

	t.Run("another bsr key", func(t *testing.T) {
		got, err := convert(t, record(t, wrapper, "first"), kms.TestWrapper(t))
		assert.Error(t, err)
		assert.Empty(t, got)
	})

	// Any changed or missing object refuses the whole download.
	dir := record(t, wrapper, "first")
	var files []string
	require.NoError(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return err
	}))
	for _, name := range []string{"messages-outbound.data", "requests-inbound.data"} {
		for _, p := range files {
			if filepath.Base(p) != name {
				continue
			}
			t.Run("changed "+name, func(t *testing.T) {
				original, err := os.ReadFile(p)
				require.NoError(t, err)
				defer func() { require.NoError(t, os.WriteFile(p, original, 0o600)) }()
				changed := bytes.Replace(original, []byte("first"), []byte("wrong"), 1)
				if bytes.Equal(changed, original) {
					changed = append(bytes.Clone(original), original[len(original)-8:]...)
					changed[len(original)-1] ^= 0xff
				}
				require.NoError(t, os.WriteFile(p, changed, 0o600))
				got, err := convert(t, dir, wrapper)
				assert.Error(t, err)
				assert.Empty(t, got)
			})
		}
	}
	t.Run("missing object", func(t *testing.T) {
		for _, p := range files {
			if filepath.Base(p) == "SHA256SUM.sig" {
				require.NoError(t, os.Remove(p))
			}
		}
		got, err := convert(t, dir, wrapper)
		assert.Error(t, err)
		assert.Empty(t, got)
	})
}

// A directory of a channel or connection that stands in for another one is
// signed by the same recording, and is refused all the same.
func TestAsciicastCopiedContainer(t *testing.T) {
	wrapper := kms.TestWrapper(t)
	dir := record(t, wrapper, "first", "second")
	channels, err := filepath.Glob(filepath.Join(dir, "*.bsr", "*.connection", "*.channel"))
	require.NoError(t, err)
	require.Len(t, channels, 2)

	require.NoError(t, os.RemoveAll(channels[0]))
	require.NoError(t, os.CopyFS(channels[0], os.DirFS(channels[1])))

	got, err := convert(t, dir, wrapper)
	assert.ErrorIs(t, err, bsr.ErrSignatureVerification)
	assert.Empty(t, got)
}
