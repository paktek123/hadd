// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/recording/registry"
	"github.com/paktek123/hadd/internal/util"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// registrationNonceLength is the length of the nonce of a registration.
const registrationNonceLength = 32

// originatingKeyIdKey holds the key id of the worker whose credentials
// encrypted the upstream message being handled.
type originatingKeyIdKey struct{}

// withAuthenticatedWorkerKeyId is called only after the message was decrypted
// with that key's node information, which proves who sent it, also when other
// workers relayed it.
func withAuthenticatedWorkerKeyId(ctx context.Context, keyId string) context.Context {
	return context.WithValue(ctx, originatingKeyIdKey{}, keyId)
}

func authenticatedWorkerKeyId(ctx context.Context) string {
	keyId, _ := ctx.Value(originatingKeyIdKey{}).(string)
	return keyId
}

// recordingRegistrationTypes describes the messages to both sides.
type recordingRegistrationTypes struct{}

func (recordingRegistrationTypes) Encrypted() bool { return true }

func (recordingRegistrationTypes) AllocRequest() proto.Message {
	return &pbs.RegisterSessionRecordingRequest{}
}

func (recordingRegistrationTypes) AllocResponse() proto.Message {
	return &pbs.RegisterSessionRecordingResponse{}
}

func init() {
	// The worker needs the types to send the message. It can only fail for a
	// missing argument.
	_ = registerUpstreamMessageTypeSpecifier(context.Background(), pbs.MsgType_MSG_TYPE_REGISTER_SESSION_RECORDING, recordingRegistrationTypes{})
	_ = registerUpstreamMessageTypeSpecifier(context.Background(), pbs.MsgType_MSG_TYPE_COMPLETE_SESSION_RECORDING, recordingCompletionTypes{})
}

type recordingRegistrationHandler struct {
	recordingRegistrationTypes
	reader        db.Reader
	serversRepoFn common.ServersRepoFactory
}

var _ UpstreamMessageHandler = (*recordingRegistrationHandler)(nil)

// NewRecordingRegistrationHandler returns the controller's handler for
// MSG_TYPE_REGISTER_SESSION_RECORDING.
func NewRecordingRegistrationHandler(ctx context.Context, reader db.Reader, serversRepoFn common.ServersRepoFactory) (UpstreamMessageHandler, error) {
	const op = "handlers.NewRecordingRegistrationHandler"
	if util.IsNil(reader) || serversRepoFn == nil {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing database or servers repository")
	}
	return &recordingRegistrationHandler{reader: reader, serversRepoFn: serversRepoFn}, nil
}

// Handler creates the recording record for the worker that sent the message.
func (h *recordingRegistrationHandler) Handler(ctx context.Context, request proto.Message) (proto.Message, error) {
	const op = "handlers.(recordingRegistrationHandler).Handler"
	refused := status.Error(codes.PermissionDenied, "recording registration refused")
	failed := status.Error(codes.Internal, "recording registration failed")

	keyId := authenticatedWorkerKeyId(ctx)
	req, ok := request.(*pbs.RegisterSessionRecordingRequest)
	// The message type is not encrypted, so a field this handler does not know
	// is refused: the message may be of another type.
	if keyId == "" || !ok || len(req.ProtoReflect().GetUnknown()) > 0 ||
		req.GetSessionId() == "" || len(req.GetNonce()) != registrationNonceLength {
		return nil, refused
	}
	repo, err := h.serversRepoFn()
	if err != nil {
		event.WriteError(ctx, op, err)
		return nil, failed
	}
	workerId, err := repo.LookupWorkerIdByKeyId(ctx, keyId)
	if err != nil {
		event.WriteError(ctx, op, err)
		return nil, failed
	}
	if workerId == "" {
		return nil, refused
	}
	id, err := registry.Register(ctx, h.reader, req.GetSessionId(), workerId)
	switch {
	case errors.Match(errors.T(errors.Forbidden), err):
		return nil, refused
	case err != nil:
		event.WriteError(ctx, op, err)
		return nil, failed
	}
	return &pbs.RegisterSessionRecordingResponse{
		RecordingId: id,
		SessionId:   req.GetSessionId(),
		Nonce:       req.GetNonce(),
	}, nil
}

// recordingCompletionTypes describes the completion messages to both sides.
type recordingCompletionTypes struct{}

func (recordingCompletionTypes) Encrypted() bool { return true }

func (recordingCompletionTypes) AllocRequest() proto.Message {
	return &pbs.CompleteSessionRecordingRequest{}
}

func (recordingCompletionTypes) AllocResponse() proto.Message {
	return &pbs.CompleteSessionRecordingResponse{}
}

type recordingCompletionHandler struct {
	recordingCompletionTypes
	reader        db.Reader
	serversRepoFn common.ServersRepoFactory
}

var _ UpstreamMessageHandler = (*recordingCompletionHandler)(nil)

// NewRecordingCompletionHandler returns the controller's handler for
// MSG_TYPE_COMPLETE_SESSION_RECORDING.
func NewRecordingCompletionHandler(ctx context.Context, reader db.Reader, serversRepoFn common.ServersRepoFactory) (UpstreamMessageHandler, error) {
	const op = "handlers.NewRecordingCompletionHandler"
	if util.IsNil(reader) || serversRepoFn == nil {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing database or servers repository")
	}
	return &recordingCompletionHandler{reader: reader, serversRepoFn: serversRepoFn}, nil
}

// Handler marks the recording available for the worker that sent the message.
func (h *recordingCompletionHandler) Handler(ctx context.Context, request proto.Message) (proto.Message, error) {
	const op = "handlers.(recordingCompletionHandler).Handler"
	refused := status.Error(codes.PermissionDenied, "recording completion refused")
	failed := status.Error(codes.Internal, "recording completion failed")

	keyId := authenticatedWorkerKeyId(ctx)
	req, ok := request.(*pbs.CompleteSessionRecordingRequest)
	// The message type is not encrypted, so a field this handler does not know
	// is refused: the message may be of another type.
	if keyId == "" || !ok || len(req.ProtoReflect().GetUnknown()) > 0 ||
		req.GetSessionId() == "" || len(req.GetNonce()) != registrationNonceLength {
		return nil, refused
	}
	repo, err := h.serversRepoFn()
	if err != nil {
		event.WriteError(ctx, op, err)
		return nil, failed
	}
	workerId, err := repo.LookupWorkerIdByKeyId(ctx, keyId)
	if err != nil {
		event.WriteError(ctx, op, err)
		return nil, failed
	}
	if workerId == "" {
		return nil, refused
	}
	id, err := registry.Complete(ctx, h.reader, req.GetSessionId(), workerId)
	switch {
	case errors.Match(errors.T(errors.Forbidden), err):
		return nil, refused
	case err != nil:
		event.WriteError(ctx, op, err)
		return nil, failed
	}
	return &pbs.CompleteSessionRecordingResponse{
		RecordingId: id,
		SessionId:   req.GetSessionId(),
		Nonce:       req.GetNonce(),
	}, nil
}
