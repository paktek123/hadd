// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The BSR session summary and its signed checksums exist by the time the
// recording is finalised; without them it never validates.
func TestRecordingFactory_CloseWritesSessionSummary(t *testing.T) {
	ctx := context.Background()
	h := newFactoryHarness(t, 4<<20, 1<<20)
	f, err := NewRecordingFactory(h.deps)
	require.NoError(t, err)
	up, err := f.Wrap(ctx, okAuth(), newFakeTarget(t))
	require.NoError(t, err)
	conn, err := up.Dial(ctx)
	require.NoError(t, err)
	require.NoError(t, conn.Close())

	dir, err := h.store.Path(okAuth().SessionId)
	require.NoError(t, err)
	var sessionFiles []string
	require.NoError(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.Contains(p, ".connection") {
			sessionFiles = append(sessionFiles, d.Name())
		}
		return err
	}))
	joined := strings.Join(sessionFiles, " ")
	for _, want := range []string{"session-recording-summary.json", "SHA256SUM.sig"} {
		assert.Contains(t, joined, want)
	}
}
