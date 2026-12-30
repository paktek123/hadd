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
	rec, err := NewRecorder(ctx, sess, connectionId)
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

	opened, err := bsr.OpenSession(ctx, recordingId, fs, unwrap)
	require.NoError(t, err)
	conn, err := opened.OpenConnection(ctx, connectionId)
	require.NoError(t, err)
	root, err := fs.Open(ctx, bsr.GetBsrFileName(recordingId))
	require.NoError(t, err)
	dir, err := root.SubContainer(ctx, connectionId+".connection")
	require.NoError(t, err)

	for d, want := range map[bsr.Direction][]byte{
		bsr.Inbound:  append(bytes.Clone(secret), secret...),
		bsr.Outbound: long,
	} {
		name := "messages-" + d.String() + ".data"
		raw, err := dir.OpenFile(ctx, name, storage.WithFileAccessMode(storage.ReadOnly))
		require.NoError(t, err)
		stored, err := io.ReadAll(raw)
		require.NoError(t, err)
		assert.NotContains(t, string(stored), "typed-password", "stored sealed")
		assert.NotContains(t, string(stored), string(long[:64]), "stored sealed")

		// Without the sealer of the file it does not read.
		_, err = readData(ctx, t, dir, name)
		assert.ErrorIs(t, err, bsr.ErrSealKey)
		other := bsr.Inbound
		if d == bsr.Inbound {
			other = bsr.Outbound
		}
		wrong, err := conn.MessagesSealer(other)
		require.NoError(t, err)
		_, err = readData(ctx, t, dir, name, bsr.WithChunkSealer(wrong))
		assert.ErrorIs(t, err, bsr.ErrSealed)

		sealer, err := conn.MessagesSealer(d)
		require.NoError(t, err)
		got, err := readData(ctx, t, dir, name, bsr.WithChunkSealer(sealer))
		require.NoError(t, err)
		assert.Equal(t, want, got, d.String())
	}
}

// readData returns the packet bytes of the messages file name.
func readData(ctx context.Context, t *testing.T, dir storage.Container, name string, opts ...bsr.Option) ([]byte, error) {
	t.Helper()
	file, err := dir.OpenFile(ctx, name, storage.WithFileAccessMode(storage.ReadOnly))
	require.NoError(t, err)
	scanner, err := bsr.NewChunkScanner(ctx, file, opts...)
	require.NoError(t, err)
	var got []byte
	for {
		chunk, err := scanner.Scan(ctx)
		if err != nil {
			return got, err
		}
		switch c := chunk.(type) {
		case *rdp.DataChunk:
			got = append(got, c.Data...)
		case *bsr.EndChunk:
			return got, nil
		}
	}
}

func TestNewRecorder_Refuses(t *testing.T) {
	ctx := context.Background()
	sess, _ := newSession(t, &fstest.MemFS{})
	_, err := NewRecorder(ctx, nil, connectionId)
	assert.Error(t, err)
	_, err = NewRecorder(ctx, sess, "")
	assert.Error(t, err)
	_, err = NewRecorder(ctx, &bsr.Session{Meta: sess.Meta}, connectionId)
	assert.ErrorIs(t, err, bsr.ErrSealKey)
}

func TestRecorder_EmptyPacketStaysFailed(t *testing.T) {
	sess, _ := newSession(t, &fstest.MemFS{})
	rec, err := NewRecorder(context.Background(), sess, connectionId)
	require.NoError(t, err)
	first := rec.Capture(true, nil)
	require.Error(t, first)
	assert.Equal(t, first, rec.Capture(false, []byte("x")))
	assert.Equal(t, first, rec.Close())
}
