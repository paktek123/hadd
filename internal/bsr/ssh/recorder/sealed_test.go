// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package recorder

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/internal/fstest"
	"github.com/paktek123/hadd/internal/bsr/kms"
	bssh "github.com/paktek123/hadd/internal/bsr/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gssh "golang.org/x/crypto/ssh"
)

func TestRecorder_ChannelDataIsSealed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	lfs := fstest.NewLocalFS(ctx, dir)
	keys, err := kms.CreateKeys(ctx, kms.TestWrapper(t), sessionId)
	require.NoError(t, err)
	sess, err := bsr.NewSession(ctx, &bsr.SessionRecordingMeta{Id: recordingId, Protocol: bssh.Protocol},
		bsr.TestSessionMeta(sessionId), lfs, keys, bsr.WithSupportsMultiplex(true))
	require.NoError(t, err)
	rec, err := NewRecorder(ctx, sess, connectionId)
	require.NoError(t, err)
	ch, err := rec.Channel("session", channelId)
	require.NoError(t, err)

	str := func(s ...string) []byte {
		var out []byte
		for _, v := range s {
			out = append(out, gssh.Marshal(struct{ V string }{v})...)
		}
		return out
	}
	secrets := []string{"marker-env-value", "marker-command", "marker-typed", "marker-output"}
	require.NoError(t, ch.WriteRequest(bsr.Inbound, &gssh.Request{Type: "env", Payload: str("NAME", secrets[0])}))
	require.NoError(t, ch.WriteRequest(bsr.Inbound, &gssh.Request{Type: "exec", Payload: str(secrets[1])}))
	require.NoError(t, ch.WriteData(bsr.Inbound, []byte(secrets[2])))
	require.NoError(t, ch.WriteData(bsr.Outbound, []byte(secrets[3])))
	require.NoError(t, rec.Close())
	require.NoError(t, sess.EncodeSummary(ctx, &bsr.BaseSessionSummary{Id: recordingId, ConnectionCount: 1}))
	require.NoError(t, sess.Close(ctx))

	var messagesFile string
	require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, s := range secrets {
			assert.False(t, bytes.Contains(b, []byte(s)), "%s is readable in %s", s, filepath.Base(path))
		}
		if strings.HasSuffix(path, "messages-outbound.data") {
			messagesFile = path
		}
		return nil
	}))
	require.NotEmpty(t, messagesFile)

	// Without the recording key the file is refused, not read as plaintext.
	f, err := os.Open(messagesFile)
	require.NoError(t, err)
	defer f.Close()
	scanner, err := bsr.NewChunkScanner(ctx, f)
	require.NoError(t, err)
	head, err := scanner.Scan(ctx)
	require.NoError(t, err)
	assert.Equal(t, bsr.SealedEncryption, head.(*bsr.HeaderChunk).Encryption)
	c, err := scanner.Scan(ctx)
	assert.ErrorIs(t, err, bsr.ErrSealKey)
	assert.Nil(t, c)
	assert.NotErrorIs(t, err, io.EOF)
}

func TestNewRecorder_NeedsTheRecordingKey(t *testing.T) {
	ctx := context.Background()
	keys, err := kms.CreateKeys(ctx, kms.TestWrapper(t), sessionId)
	require.NoError(t, err)
	sess, err := bsr.NewSession(ctx, &bsr.SessionRecordingMeta{Id: recordingId, Protocol: bssh.Protocol},
		bsr.TestSessionMeta(sessionId), &fstest.MemFS{}, keys, bsr.WithSupportsMultiplex(true))
	require.NoError(t, err)
	keys.BsrKey = nil
	rec, err := NewRecorder(ctx, sess, connectionId)
	assert.ErrorIs(t, err, bsr.ErrSealKey)
	assert.Nil(t, rec)
}
