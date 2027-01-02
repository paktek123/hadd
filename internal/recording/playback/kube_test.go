// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package playback_test

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/kms"
	"github.com/paktek123/hadd/internal/bsr/kube"
	"github.com/paktek123/hadd/internal/bsr/kube/recorder"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/bsrfs"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/scratch"
	"github.com/paktek123/hadd/internal/recording/playback"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordKube writes a kubernetes recording with one stream for each request,
// and returns the directory that stands for the bucket.
func recordKube(t *testing.T, wrapper wrapping.Wrapper, requests ...string) string {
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
	session, err := bsr.NewSession(ctx, bsr.TestSessionRecordingMeta(sessionId, kube.Protocol),
		bsr.TestSessionMeta(sessionId), recording, keys, bsr.WithSupportsMultiplex(true))
	require.NoError(t, err)
	rec, err := recorder.NewRecorder(ctx, session, "cr_playback001")
	require.NoError(t, err)
	for i, request := range requests {
		s, err := rec.Stream("chr_playback00"+string(rune('1'+i)), "exec", []byte(request))
		require.NoError(t, err)
		require.NoError(t, s.Write(kube.ResizeChunkType, bsr.Inbound, []byte(`{"Width":132,"Height":40}`)))
		require.NoError(t, s.Write(kube.DataChunkType, bsr.Inbound, []byte("typed-input")))
		// A character split between two messages.
		require.NoError(t, s.Write(kube.DataChunkType, bsr.Outbound, []byte("shown \xc3")))
		require.NoError(t, s.Write(kube.DataChunkType, bsr.Outbound, []byte("\xa9")))
		require.NoError(t, s.Write(kube.StderrChunkType, bsr.Outbound, []byte("warning")))
		require.NoError(t, s.Write(kube.StatusChunkType, bsr.Outbound, []byte("status-text")))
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

func kubeCast(t *testing.T, dir string, wrapper wrapping.Wrapper) (string, error) {
	t.Helper()
	ctx := context.Background()
	var out bytes.Buffer
	err := playback.KubeAsciicast(ctx, playback.NewFS(sessionId, bucket(dir)), sessionId,
		playback.Unwrapper(ctx, wrapper, sessionId), &out)
	return out.String(), err
}

func TestKubeAsciicast(t *testing.T) {
	const terminal = `{"command":["sh"],"tty":true}`
	const pipe = `{"command":["tar","xf","-"],"tty":false}`
	wrapper := kms.TestWrapper(t)

	t.Run("a terminal stream", func(t *testing.T) {
		got, err := kubeCast(t, recordKube(t, wrapper, terminal), wrapper)
		require.NoError(t, err)
		assert.Contains(t, got, `"version":2`)
		assert.Contains(t, got, `"width":132,"height":40`)
		assert.Contains(t, got, `"o","shown "`)
		assert.Contains(t, got, `"o","é"`)
		assert.Contains(t, got, `"o","warning"`)
		assert.NotContains(t, got, "typed-input")
		assert.NotContains(t, got, "status-text")
	})

	t.Run("streams without a terminal are left out", func(t *testing.T) {
		got, err := kubeCast(t, recordKube(t, wrapper, pipe, terminal), wrapper)
		require.NoError(t, err)
		assert.Equal(t, 1, strings.Count(got, `"o","shown "`), got)

		got, err = kubeCast(t, recordKube(t, wrapper, pipe), wrapper)
		assert.ErrorIs(t, err, playback.ErrNoTerminal)
		assert.Empty(t, got)
	})

	t.Run("another bsr key", func(t *testing.T) {
		got, err := kubeCast(t, recordKube(t, wrapper, terminal), kms.TestWrapper(t))
		assert.Error(t, err)
		assert.Empty(t, got)
	})

	t.Run("a changed object", func(t *testing.T) {
		dir := recordKube(t, wrapper, terminal)
		var changed int
		require.NoError(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || d.Name() != "messages-outbound.data" {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			b[len(b)-1] ^= 0xff
			changed++
			return os.WriteFile(p, b, 0o600)
		}))
		require.Positive(t, changed)
		got, err := kubeCast(t, dir, wrapper)
		assert.Error(t, err)
		assert.Empty(t, got)
	})
}
