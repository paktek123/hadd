// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"google.golang.org/protobuf/proto"
)

// errRecordingNotRegistered is fixed, so that nothing the controller or the
// connection says reaches the caller.
var errRecordingNotRegistered = errors.New("worker: session recording was not registered")

// recordingRegistrar implements sshproxy.RecordingRegistrar by asking the
// controller, in a message encrypted with the worker's node credentials.
type recordingRegistrar struct {
	send func(context.Context, proto.Message) (proto.Message, error)
}

// RegisterRecording returns an error unless the controller answered with a
// recording id.
func (r recordingRegistrar) RegisterRecording(ctx context.Context, sessionId string) error {
	if r.send == nil || sessionId == "" {
		return errRecordingNotRegistered
	}
	resp, err := r.send(ctx, &pbs.RegisterSessionRecordingRequest{SessionId: sessionId})
	if err != nil {
		return errRecordingNotRegistered
	}
	if got, ok := resp.(*pbs.RegisterSessionRecordingResponse); !ok || got.GetRecordingId() == "" {
		return errRecordingNotRegistered
	}
	return nil
}

// sendWhenConnected is SendUpstreamMessage for a worker that may not have a
// controller connection yet.
func (w *Worker) sendWhenConnected(ctx context.Context, m proto.Message) (proto.Message, error) {
	if w.controllerUpstreamMsgConn.Load() == nil {
		return nil, errRecordingNotRegistered
	}
	return w.SendUpstreamMessage(ctx, m)
}
