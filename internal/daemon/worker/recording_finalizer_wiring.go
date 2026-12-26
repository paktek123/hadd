// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"time"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/paktek123/hadd/internal/bsr/kms"
	sshproxy "github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/bsrfs"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/scratch"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/upload"
	"github.com/paktek123/hadd/internal/storage"
)

// sshFinalizerInputs are what the ssh recording finalizer needs besides the
// scratch store. Both are required.
type sshFinalizerInputs struct {
	Buckets RecordingBucketSource
	Wrapper wrapping.Wrapper
}

// realUploadClock is the production upload.Clock.
type realUploadClock struct{}

// Sleep implements upload.Clock.
func (realUploadClock) Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// sshUploadEvents writes upload events as system events. It forwards the event
// class and attempt number only: no paths, bucket names, credentials or error
// text.
type sshUploadEvents struct{ write sysEventWriter }

// Emit implements upload.EventSink.
func (e sshUploadEvents) Emit(ev upload.Event) {
	if e.write != nil {
		e.write(context.Background(), "worker.sshRecordingUpload", "ssh recording upload",
			"result", string(ev.Type), "attempt", ev.Attempt)
	}
}

// bsrUnwrapper unwraps the keys of a finished recording with the worker's bsr
// KMS wrapper, so the recording can be validated before upload.
func bsrUnwrapper(wrapper wrapping.Wrapper) kms.KeyUnwrapCallbackFunc {
	return func(w kms.WrappedKeys) (kms.UnwrappedKeys, error) {
		ctx := context.Background()
		k := &kms.Keys{WrappedBsrKey: w.WrappedBsrKey, WrappedPrivKey: w.WrappedPrivKey}
		if _, err := k.UnwrapBsrKey(ctx, wrapper); err != nil {
			return kms.UnwrappedKeys{}, errors.New("worker: bsr key unwrap failed")
		}
		if _, err := k.UnwrapPrivKey(ctx, wrapper); err != nil {
			return kms.UnwrappedKeys{}, errors.New("worker: bsr key unwrap failed")
		}
		return kms.UnwrappedKeys{BsrKey: k.BsrKey, PrivKey: k.PrivKey}, nil
	}
}

// sshFinalizerFor builds the production finalizer. It returns a nil interface
// when the scratch store, bucket source or bsr wrapper is missing, or when the
// finalizer cannot be built, so installSSHRecording keeps recording refused.
func sshFinalizerFor(s *scratch.Store, in sshFinalizerInputs, write sysEventWriter) sshproxy.RecordingFinalizer {
	if s == nil || isNilIface(in.Buckets) || isNilIface(in.Wrapper) {
		return nil
	}
	f, err := newRecordingFinalizer(recordingFinalizerDeps{
		Scratch: s,
		Buckets: in.Buckets,
		Validator: bsrValidator{
			openFS: func(rec upload.Recording) (storage.FS, error) {
				return bsrfs.New(s, rec.SessionID)
			},
			unwrap: bsrUnwrapper(in.Wrapper),
		},
		Clock:  realUploadClock{},
		Events: sshUploadEvents{write: write},
	})
	if err != nil {
		return nil
	}
	return f
}
