// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// sessionRecordingBucketFn returns the recording bucket (with its secret) for
// a session, for the requesting worker only, or nil when the session needs
// none. The inputs are the session id and the requesting worker id. The
// default returns nil: no target accepts storage_bucket_id yet, so no session
// can require recording and LookupSession is unchanged (enforcement-first,
// Refs #528). The real implementation builds a RecordingBucketGateInput from
// stored target and session state (never from the request) and calls
// recordingBucketForWorker with a repository-backed source.
var sessionRecordingBucketFn = func(ctx context.Context, sessionId, requestingWorkerId string) (*pbs.RecordingBucket, error) {
	return nil, nil
}

// lookupSessionRecordingBucket calls fn and maps any failure to a fixed gRPC
// error that carries no bucket or secret text. A nil fn returns nil, so the
// response simply has no bucket (fail closed: the worker then refuses a
// session that requires recording).
func lookupSessionRecordingBucket(ctx context.Context, fn func(context.Context, string, string) (*pbs.RecordingBucket, error), sessionId, workerId string) (*pbs.RecordingBucket, error) {
	if fn == nil {
		return nil, nil
	}
	rb, err := fn(ctx, sessionId, workerId)
	if err != nil {
		// The cause is dropped: it could carry bucket or secret text.
		return nil, status.Error(codes.Internal, "Error reading session recording bucket.")
	}
	return rb, nil
}
