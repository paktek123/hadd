// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"github.com/hashicorp/boundary/sdk/pbs/plugin"
)

// RecordingBucketGateInput is everything the decision to hand a session its
// recording bucket credential may depend on. Every field comes from stored
// state (the target, the session and the bucket's credential state), never
// from the request, except RequestingWorkerId which is compared to the session's
// worker.
type RecordingBucketGateInput struct {
	// TargetRequiresRecording is the target's own recording flag.
	TargetRequiresRecording bool
	// SessionActive is true while the session may still accept connections.
	SessionActive bool
	// SessionWorkerId is the worker the session is assigned to.
	SessionWorkerId string
	// RequestingWorkerId is the worker that called LookupSession.
	RequestingWorkerId string
	// BucketId is the storage bucket resolved from the target's storage_bucket_id.
	BucketId string
	// WorkerMatchesBucketFilter is true when the requesting worker matches the
	// bucket's worker filter.
	WorkerMatchesBucketFilter bool
	// BucketState is the bucket's current credential state, nil when unknown.
	BucketState *plugin.StorageBucketCredentialState
}

// RecordingBucketCredentialAllowed reports whether LookupSession may include
// the secret recording bucket credential. It fails closed. The credential is
// only allowed when the target requires recording, the session is active and
// assigned to the requesting worker, a bucket is set, the worker matches the
// bucket's worker filter, and no report says that the bucket can not be
// written. It returns only a boolean so no caller can leak a reason that
// contains bucket or credential data.
func RecordingBucketCredentialAllowed(in RecordingBucketGateInput) bool {
	switch {
	case !in.TargetRequiresRecording,
		!in.SessionActive,
		in.SessionWorkerId == "",
		in.RequestingWorkerId == "",
		in.SessionWorkerId != in.RequestingWorkerId,
		in.BucketId == "",
		!in.WorkerMatchesBucketFilter:
		return false
	}
	// No report is not a refusal: the worker writes a test object to the bucket
	// before it connects to the target. A report must say that writing works.
	if in.BucketState == nil {
		return true
	}
	w := in.BucketState.GetState().GetWrite()
	return w != nil && w.GetState() == plugin.StateType_STATE_TYPE_OK
}
