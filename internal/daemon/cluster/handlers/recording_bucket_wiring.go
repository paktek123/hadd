// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	"github.com/hashicorp/boundary/sdk/pbs/plugin"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
)

// recordingBucketDeps reads the stored state that decides whether a session's
// worker receives the recording bucket credential.
type recordingBucketDeps struct {
	session func(ctx context.Context, sessionId string) (*session.Session, error)
	target  func(ctx context.Context, targetId string) (target.Target, error)
	source  func(ctx context.Context, workerId string) (recordingBucketSource, error)
	states  workerBucketStateLister
}

// lookup returns the recording bucket for the requesting worker, or nil. Every
// input comes from stored state; only the worker id comes from the request and
// it is compared with the session's assigned worker. A session or target that
// cannot be read gives nil: the worker then refuses a session that requires
// recording. A failure after the gate allowed is an error.
func (d recordingBucketDeps) lookup(ctx context.Context, sessionId, workerId string) (*pbs.RecordingBucket, error) {
	if d.session == nil || d.target == nil || d.source == nil || d.states == nil || sessionId == "" || workerId == "" {
		return nil, nil
	}
	s, err := d.session(ctx, sessionId)
	if err != nil || s == nil || s.TargetId == "" || len(s.States) == 0 {
		return nil, nil
	}
	t, err := d.target(ctx, s.TargetId)
	if err != nil || t == nil || !t.GetEnableSessionRecording() || t.GetStorageBucketId() == "" {
		return nil, nil
	}
	var states map[string]*plugin.StorageBucketCredentialState
	if states, err = d.states(ctx, workerId); err != nil {
		return nil, nil
	}
	status := s.States[0].Status
	in := RecordingBucketGateInput{
		TargetRequiresRecording: true,
		SessionActive:           status == session.StatusPending || status == session.StatusActive,
		SessionWorkerId:         s.ProtocolWorkerId,
		RequestingWorkerId:      workerId,
		BucketId:                t.GetStorageBucketId(),
		BucketState:             states[t.GetStorageBucketId()],
	}
	if !RecordingBucketCredentialAllowed(in) {
		return nil, nil
	}
	src, err := d.source(ctx, workerId)
	if err != nil {
		src = nil // recordingBucketForWorker refuses a missing source
	}
	return recordingBucketForWorker(ctx, in, src)
}
