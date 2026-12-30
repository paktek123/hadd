// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"testing"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/bsr/kms"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/bsrfs"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/scratch"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/upload"
	"github.com/paktek123/hadd/internal/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const rdpTestSession = "s_1234567890"

type rdpTestDeps struct {
	bucketErr, registerErr     error
	registered, finalized, got int
}

func (d *rdpTestDeps) SessionMeta(context.Context, string) (*bsr.SessionMeta, error) {
	return bsr.TestSessionMeta(rdpTestSession), nil
}
func (d *rdpTestDeps) CheckBucket(context.Context, string) error { return d.bucketErr }
func (d *rdpTestDeps) RegisterRecording(context.Context, string) error {
	d.registered++
	return d.registerErr
}

func (d *rdpTestDeps) Finalize(context.Context, string) (upload.Result, error) {
	d.finalized++
	return upload.Result{}, nil
}

func (d *rdpTestDeps) RecordingFinalized(_ context.Context, _ string, _ upload.Result, err error) {
	if err == nil {
		d.got++
	}
}

func TestRdpRecorder(t *testing.T) {
	ctx := context.Background()
	store, err := scratch.New(t.TempDir(), 1<<30)
	require.NoError(t, err)
	wrapper := kms.TestWrapper(t)
	fakes := &rdpTestDeps{}
	deps := rdpRecordingDeps{
		Scratch: store, Finalizer: fakes, Bucket: fakes, Registrar: fakes, Reporter: fakes,
		Wrapper: wrapper, Sessions: fakes,
	}
	r := &rdpRecorder{deps: deps}

	// A recording that can not be started leaves nothing reserved.
	for _, set := range []func(){
		func() { fakes.bucketErr = errors.New("no") },
		func() { fakes.bucketErr, fakes.registerErr = nil, errors.New("no") },
	} {
		set()
		_, err = r.Start(ctx, rdpTestSession, "sc_1234567890")
		assert.ErrorIs(t, err, errRdpRecording)
		assert.Zero(t, store.Used())
	}
	fakes.registerErr = nil

	// An abandoned recording is dropped, and the session can try again.
	rec, err := r.Start(ctx, rdpTestSession, "sc_1234567890")
	require.NoError(t, err)
	rec.Abandon()
	assert.Zero(t, store.Used())
	assert.Zero(t, fakes.finalized)

	rec, err = r.Start(ctx, rdpTestSession, "sc_1234567890")
	require.NoError(t, err)
	// One recording at a time.
	_, err = r.Start(ctx, rdpTestSession, "sc_2234567890")
	assert.ErrorIs(t, err, errRdpRecording)
	require.NoError(t, rec.Capture(true, []byte("typed secret")))
	require.NoError(t, rec.Close())
	require.NoError(t, rec.Close())
	rec.Abandon() // does nothing after Close
	assert.Equal(t, 1, fakes.finalized)
	assert.Equal(t, 1, fakes.got)
	assert.NotZero(t, store.Used(), "the data is kept for the upload")
	assert.Error(t, rec.Capture(true, []byte("late")))

	fs, err := bsrfs.New(store, rdpTestSession)
	require.NoError(t, err)
	v, err := bsr.Validate(ctx, rdpTestSession, fs, bsrUnwrapper(wrapper))
	require.NoError(t, err)
	assert.True(t, v.Valid)

	// A session has one recording.
	_, err = r.Start(ctx, rdpTestSession, "sc_3234567890")
	assert.ErrorIs(t, err, errRdpRecording)
}

func TestInstallRdpRecording_NeedsEverything(t *testing.T) {
	var missing []any
	ok := installRdpRecording(context.Background(), rdpRecordingDeps{}, func(_ context.Context, _ event.Op, _ string, kv ...any) { missing = kv })
	assert.False(t, ok)
	assert.NotEmpty(t, missing)
}

// A packet that can not be written marks the recording incomplete, so it is
// never finished and uploaded as a whole one.
func TestRdpRecording_CaptureFailureMarksIncomplete(t *testing.T) {
	ctx := context.Background()
	store, err := scratch.New(t.TempDir(), 1<<30)
	require.NoError(t, err)
	fakes := &rdpTestDeps{}
	var events []string
	r := &rdpRecorder{deps: rdpRecordingDeps{
		Scratch: store, Finalizer: fakes, Bucket: fakes, Registrar: fakes, Reporter: fakes,
		Wrapper: kms.TestWrapper(t), Sessions: fakes,
		Events: func(_ context.Context, _ event.Op, msg string, _ ...any) { events = append(events, msg) },
	}}
	rec, err := r.Start(ctx, rdpTestSession, "sc_1234567890")
	require.NoError(t, err)
	require.NoError(t, rec.Capture(true, []byte("first")))
	// The recorder refuses an empty packet, a failure the store does not see.
	require.Error(t, rec.Capture(true, nil))
	require.Error(t, rec.Capture(true, []byte("second")))
	assert.ErrorIs(t, store.Finish(rdpTestSession), scratch.ErrIncomplete)
	assert.Equal(t, []string{"rdp session recording is incomplete"}, events)
	require.Error(t, rec.Close())
}
