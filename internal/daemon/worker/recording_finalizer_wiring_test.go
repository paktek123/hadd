// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"os"
	"testing"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/kms"
	bsrssh "github.com/paktek123/hadd/internal/bsr/ssh"
	"github.com/paktek123/hadd/internal/bsr/ssh/recorder"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/bsrfs"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/scratch"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/upload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeBSRWith(t *testing.T, wrapper wrapping.Wrapper, sid string) *scratch.Store {
	t.Helper()
	ctx := context.Background()
	store, err := scratch.New(t.TempDir(), 8<<20)
	require.NoError(t, err)
	require.NoError(t, store.Reserve(sid, 4<<20))
	fs, err := bsrfs.New(store, sid)
	require.NoError(t, err)
	keys, err := kms.CreateKeys(ctx, wrapper, sid)
	require.NoError(t, err)
	sess, err := bsr.NewSession(ctx, bsr.TestSessionRecordingMeta(sid, bsrssh.Protocol), bsr.TestSessionMeta(sid), fs, keys, bsr.WithSupportsMultiplex(true))
	require.NoError(t, err)
	rec, err := recorder.NewRecorder(ctx, sess, "cr_1234567890")
	require.NoError(t, err)
	require.NoError(t, rec.Close())
	require.NoError(t, sess.EncodeSummary(ctx, &bsr.BaseSessionSummary{Id: sid, ConnectionCount: 1}))
	require.NoError(t, sess.Close(ctx))
	return store
}

func TestSshFinalizerFor_MissingInput(t *testing.T) {
	store, err := scratch.New(t.TempDir(), 1<<20)
	require.NoError(t, err)
	w := kms.TestWrapper(t)
	b := &memBucket{files: map[string][]byte{}}

	assert.Nil(t, sshFinalizerFor(nil, sshFinalizerInputs{Buckets: b, Wrapper: w}, nil))
	assert.Nil(t, sshFinalizerFor(store, sshFinalizerInputs{Wrapper: w}, nil))
	assert.Nil(t, sshFinalizerFor(store, sshFinalizerInputs{Buckets: b}, nil))
	assert.NotNil(t, sshFinalizerFor(store, sshFinalizerInputs{Buckets: b, Wrapper: w}, nil))

	assert.Nil(t, sshRecordingDepsFor(store, nil).Finalizer)
	d := sshRecordingDepsFor(store, nil, sshFinalizerInputs{Buckets: b, Wrapper: w})
	require.NotNil(t, d.Finalizer)
	// A finalizer alone never installs the factory: Specs is missing.
	installed, err := installSSHRecording(context.Background(), d, nil)
	require.NoError(t, err)
	assert.False(t, installed)
}

// The production finalizer unwraps the recording keys with the bsr wrapper,
// uploads, and only then lets the scratch data go.
func TestSshFinalizerFor_Upload(t *testing.T) {
	const sid = "s_1234567890"
	for _, fail := range []bool{false, true} {
		w := kms.TestWrapper(t)
		store := writeBSRWith(t, w, sid)
		dir, err := store.Path(sid)
		require.NoError(t, err)
		b := &memBucket{files: map[string][]byte{}, failPut: fail}
		require.NoError(t, store.Finish(sid))

		f := sshFinalizerFor(store, sshFinalizerInputs{Buckets: b, Wrapper: w}, nil)
		require.NotNil(t, f)
		ctx, cancel := context.WithCancel(context.Background())
		if fail {
			// Stop the retry backoff at once.
			cancel()
		}
		res, ferr := f.Finalize(ctx, sid)
		cancel()
		if fail {
			_, serr := os.Stat(dir)
			assert.NoError(t, serr, "a failed upload keeps scratch")
			assert.NotEqual(t, upload.StatusUploaded, res.Status)
			continue
		}
		require.NoError(t, ferr)
		require.Equal(t, upload.StatusUploaded, res.Status)
		assert.NotEmpty(t, b.files)
		_, serr := os.Stat(dir)
		assert.True(t, os.IsNotExist(serr), "scratch is removed after upload")
	}
}
