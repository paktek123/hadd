// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"

	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/runbook"
	"github.com/paktek123/hadd/internal/runbook/runrequest"
	"github.com/paktek123/hadd/internal/util"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// runbookResultTypes describes the messages to both sides.
type runbookResultTypes struct{}

func (runbookResultTypes) Encrypted() bool { return true }

func (runbookResultTypes) AllocRequest() proto.Message { return &pbs.ReportRunbookResultRequest{} }

func (runbookResultTypes) AllocResponse() proto.Message { return &pbs.ReportRunbookResultResponse{} }

func init() {
	// The worker needs the types to send the message. It can only fail for a
	// missing argument.
	_ = registerUpstreamMessageTypeSpecifier(context.Background(), pbs.MsgType_MSG_TYPE_REPORT_RUNBOOK_RESULT, runbookResultTypes{})
}

// runbookFinisher records how runs finished (runrequest.Finisher).
type runbookFinisher interface {
	Finish(ctx context.Context, sessionId, workerId string, outcome runbook.Outcome) error
}

type runbookResultHandler struct {
	runbookResultTypes
	runs          runbookFinisher
	serversRepoFn common.ServersRepoFactory
}

var _ UpstreamMessageHandler = (*runbookResultHandler)(nil)

// NewRunbookResultHandler returns the controller's handler for
// MSG_TYPE_REPORT_RUNBOOK_RESULT.
func NewRunbookResultHandler(ctx context.Context, runs runbookFinisher, serversRepoFn common.ServersRepoFactory) (UpstreamMessageHandler, error) {
	if util.IsNil(runs) || serversRepoFn == nil {
		return nil, errors.New("handlers: missing run finisher or servers repository")
	}
	return &runbookResultHandler{runs: runs, serversRepoFn: serversRepoFn}, nil
}

// Handler records the report of the worker that sent the message.
func (h *runbookResultHandler) Handler(ctx context.Context, request proto.Message) (proto.Message, error) {
	const op = "handlers.(runbookResultHandler).Handler"
	refused := status.Error(codes.PermissionDenied, "runbook result refused")
	failed := status.Error(codes.Internal, "runbook result could not be recorded")

	keyId := authenticatedWorkerKeyId(ctx)
	req, ok := request.(*pbs.ReportRunbookResultRequest)
	if keyId == "" || !ok || req.GetSessionId() == "" || len(req.ProtoReflect().GetUnknown()) > 0 {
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
	err = h.runs.Finish(ctx, req.GetSessionId(), workerId, runbook.Outcome(req.GetOutcome()))
	switch {
	case errors.Is(err, runrequest.ErrForbidden):
		return nil, refused
	case err != nil:
		event.WriteError(ctx, op, err, event.WithInfo("session_id", req.GetSessionId()))
		return nil, failed
	}
	return &pbs.ReportRunbookResultResponse{SessionId: req.GetSessionId(), Recorded: true}, nil
}
