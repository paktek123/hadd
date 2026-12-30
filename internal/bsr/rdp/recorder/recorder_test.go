// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package recorder

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/internal/fstest"
	"github.com/paktek123/hadd/internal/bsr/kms"
	"github.com/paktek123/hadd/internal/bsr/rdp"
	"github.com/paktek123/hadd/internal/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	sessionId    = "s_1234567890"
	recordingId  = "sr_1234567890"
	connectionId = "cr_1234567890"
)

func newSession(t *testing.T, fs *fstest.MemFS) (*bsr.Session, *kms.Keys) {
	t.Helper()
	ctx := context.Background()
	keys, err := kms.CreateKeys(ctx, kms.TestWrapper(t), sessionId)
	require.NoError(t, err)
	s, err := bsr.NewSession(ctx, &bsr.SessionRecordingMeta{Id: recordingId, Protocol: rdp.Protocol},
		bsr.TestSessionMeta(sessionId), fs, keys)
	require.NoError(t, err)
	return s, keys
}

func TestRecorder_RoundTrip(t *testing.T) {
	ctx := context.Background()
	fs := &fstest.MemFS{}
	sess, keys := newSession(t, fs)
	rec, err := NewRecorder(ctx, sess, keys, connectionId)
	require.NoError(t, err)

	secret := []byte("typed-password-in-a-packet")
	long := bytes.Repeat([]byte{7}, rdp.MaxPacketSize) // split over two chunks
	require.NoError(t, rec.Capture(true, secret))
	require.NoError(t, rec.Capture(false, long))
	require.NoError(t, rec.Capture(true, secret))
	require.NoError(t, rec.Close())
	require.NoError(t, rec.Close())
	assert.Error(t, rec.Capture(true, secret))

	require.NoError(t, sess.EncodeSummary(ctx, &bsr.BaseSessionSummary{
		Id: recordingId, ConnectionCount: 1, StartTime: time.Now(), EndTime: time.Now(),
	}))
	require.NoError(t, sess.Close(ctx))

	unwrap := func(kms.WrappedKeys) (kms.UnwrappedKeys, error) {
		return kms.UnwrappedKeys{BsrKey: keys.BsrKey, PrivKey: keys.PrivKey}, nil
	}
	v, err := bsr.Validate(ctx, recordingId, fs, unwrap)
	require.NoError(t, err)
	assert.True(t, v.Valid)

	root, err := fs.Open(ctx, bsr.GetBsrFileName(recordingId))
	require.NoError(t, err)
	conn, err := root.SubContainer(ctx, connectionId+".connection")
	require.NoError(t, err)
	cipher, err := rdp.NewCipher(keys, recordingId, connectionId)
	require.NoError(t, err)

	for d, want := range map[bsr.Direction][]byte{
		bsr.Inbound:  append(bytes.Clone(secret), secret...),
		bsr.Outbound: long,
	} {
		file, err := conn.OpenFile(ctx, "messages-"+d.String()+".data", storage.WithFileAccessMode(storage.ReadOnly))
		require.NoError(t, err)
		scanner, err := bsr.NewChunkScanner(ctx, file)
		require.NoError(t, err)
		var got []byte
		var seq uint64
		for {
			chunk, err := scanner.Scan(ctx)
			if err == io.EOF {
				break
			}
			require.NoError(t, err)
			dc, ok := chunk.(*rdp.DataChunk)
			if !ok {
				if _, end := chunk.(*bsr.EndChunk); end {
					break
				}
				continue
			}
			assert.NotContains(t, string(dc.Data), "typed-password")
			plain, err := cipher.Open(d, seq, dc.Data)
			require.NoError(t, err)
			seq++
			got = append(got, plain...)
		}
		assert.Equal(t, want, got, d.String())
	}
}

func TestNewRecorder_Refuses(t *testing.T) {
	ctx := context.Background()
	sess, keys := newSession(t, &fstest.MemFS{})
	_, err := NewRecorder(ctx, nil, keys, connectionId)
	assert.Error(t, err)
	_, err = NewRecorder(ctx, sess, keys, "")
	assert.Error(t, err)
	_, err = NewRecorder(ctx, sess, nil, connectionId)
	assert.ErrorIs(t, err, rdp.ErrSealKey)
}

func TestRecorder_EmptyPacketStaysFailed(t *testing.T) {
	sess, keys := newSession(t, &fstest.MemFS{})
	rec, err := NewRecorder(context.Background(), sess, keys, connectionId)
	require.NoError(t, err)
	first := rec.Capture(true, nil)
	require.Error(t, first)
	assert.Equal(t, first, rec.Capture(false, []byte("x")))
	assert.Equal(t, first, rec.Close())
}
