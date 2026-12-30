// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"strings"

	"github.com/paktek123/hadd/globals"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"google.golang.org/protobuf/proto"
)

// errRecordingNotRegistered is fixed, so that nothing the controller or the
// connection says reaches the caller.
var errRecordingNotRegistered = errors.New("worker: session recording was not registered")

// errRecordingNotReported is fixed, like errRecordingNotRegistered.
var errRecordingNotReported = errors.New("worker: recording upload was not reported")

// recordingRegistrar implements sshproxy.RecordingRegistrar by asking the
// controller, in a message encrypted with the worker's node credentials.
type recordingRegistrar struct {
	send func(context.Context, proto.Message) (proto.Message, error)
}

// RegisterRecording returns an error unless the controller answered this very
// request: the response must repeat the session id and the fresh nonce, and
// name a session recording. Relaying workers hold neither the key to write such
// a response nor an earlier one with this nonce.
func (r recordingRegistrar) RegisterRecording(ctx context.Context, sessionId string) error {
	if r.send == nil || sessionId == "" {
		return errRecordingNotRegistered
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return errRecordingNotRegistered
	}
	// The sender gets its own copy, so the comparison is with what was made
	// here.
	resp, err := r.send(ctx, &pbs.RegisterSessionRecordingRequest{SessionId: sessionId, Nonce: bytes.Clone(nonce)})
	if err != nil {
		return errRecordingNotRegistered
	}
	got, ok := resp.(*pbs.RegisterSessionRecordingResponse)
	if !ok || got.GetSessionId() != sessionId || !bytes.Equal(got.GetNonce(), nonce) ||
		!strings.HasPrefix(got.GetRecordingId(), globals.SessionRecordingPrefix+"_") {
		return errRecordingNotRegistered
	}
	return nil
}

// ReportUploaded tells the controller that the upload of the session's
// recording is verified. As in RegisterRecording, only an answer to this very
// request counts.
func (r recordingRegistrar) ReportUploaded(ctx context.Context, sessionId string) error {
	if r.send == nil || sessionId == "" {
		return errRecordingNotReported
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return errRecordingNotReported
	}
	resp, err := r.send(ctx, &pbs.CompleteSessionRecordingRequest{SessionId: sessionId, Nonce: bytes.Clone(nonce)})
	if err != nil {
		return errRecordingNotReported
	}
	got, ok := resp.(*pbs.CompleteSessionRecordingResponse)
	if !ok || got.GetSessionId() != sessionId || !bytes.Equal(got.GetNonce(), nonce) ||
		!strings.HasPrefix(got.GetRecordingId(), globals.SessionRecordingPrefix+"_") {
		return errRecordingNotReported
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
