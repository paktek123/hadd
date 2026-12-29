// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"

	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
)

// NewControllerBucketSource composes the controller-backed recording bucket
// source: the session client reads LookupSession on behalf of workerId, the
// lookup copies the bucket descriptor and secret into a redacting
// SessionBucketRef, and the opener opens the bucket. The secret is released as
// soon as the opener returns and nothing is cached across sessions.
//
// It fails closed: a nil client, empty worker id or nil opener produce a
// source that refuses every session with ErrRecordingBucketUnavailable.
func NewControllerBucketSource(client sessionLookupClient, workerId string, open SessionBucketOpener) RecordingBucketSource {
	return NewSessionBucketSource(
		NewLookupSessionBucketLookup(NewSessionLookupFunc(client, workerId)),
		open,
	)
}

// sessionBucketSource is the worker's production bucket source. The controller
// connection and the worker id are read at each use, because neither exists yet
// when the worker is built; until they do, every session is refused.
func (w *Worker) sessionBucketSource(workerId func() string, open SessionBucketOpener) RecordingBucketSource {
	return NewSessionBucketSource(NewLookupSessionBucketLookup(w.lookupRecordedSession(workerId)), open)
}

// lookupRecordedSession asks the controller about a session, naming this
// worker.
func (w *Worker) lookupRecordedSession(workerId func() string) SessionLookupFunc {
	return func(ctx context.Context, sessionId string) (*services.LookupSessionResponse, error) {
		conn := w.GrpcClientConn.Load()
		if conn == nil || workerId == nil {
			return nil, ErrNoRecordingBucket
		}
		return NewSessionLookupFunc(services.NewSessionServiceClient(conn), workerId())(ctx, sessionId)
	}
}

// recordingCredentials reads the injected credentials of a session from the
// controller.
func (w *Worker) recordingCredentials(workerId func() string) func(context.Context, string) ([]*services.RecordingCredential, error) {
	lookup := w.lookupRecordedSession(workerId)
	return func(ctx context.Context, sessionId string) ([]*services.RecordingCredential, error) {
		resp, err := lookup(ctx, sessionId)
		if err != nil {
			return nil, err
		}
		return resp.GetRecordingCredentials(), nil
	}
}
