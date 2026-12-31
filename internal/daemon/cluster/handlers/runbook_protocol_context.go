// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	"github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/types"
	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/errors"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	intglobals "github.com/paktek123/hadd/internal/globals"
	"github.com/paktek123/hadd/internal/runbook/dispatch"
	"github.com/paktek123/hadd/internal/runbook/run"
	"github.com/paktek123/hadd/internal/runbook/source"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/util"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// runbookRuns starts approved runbook runs (runrequest.Starter).
type runbookRuns interface {
	HasRun(ctx context.Context, sessionId string) (bool, error)
	Start(ctx context.Context, sessionId, connectionId, workerId string) (string, run.Request, error)
	Refused(ctx context.Context, sessionId string) error
}

// SetRunbookRuns lets AuthorizeConnection send the worker the approved run of a
// session. It is called once, before the service is registered.
func (ws *workerServiceServer) SetRunbookRuns(runs runbookRuns, fetcher source.Fetcher) {
	ws.runbookRuns, ws.runbookFetcher = runs, fetcher
}

// withRunbookRun returns the hook of one ssh session, which next serves. A
// session with a runbook run gets next's input with the run around it, or is
// refused: it is never given an ordinary session.
func (ws *workerServiceServer) withRunbookRun(sess *session.Session, next SshProtocolContextFunc) SshProtocolContextFunc {
	if util.IsNil(ws.runbookRuns) {
		return next
	}
	return newRunbookProtocolContext(sess, next, ws.runbookRuns, ws.runbookFetcher, ws.encryptMessageToWorker)
}

// encryptMessageToWorker encrypts msg to the worker, in the form the worker's
// DecryptFn reads.
func (ws *workerServiceServer) encryptMessageToWorker(ctx context.Context, workerId string, msg proto.Message) ([]byte, error) {
	if ws.workerAuthRepoFn == nil || workerId == "" {
		return nil, errRunbookInput
	}
	repo, err := ws.workerAuthRepoFn()
	if err != nil || repo == nil {
		return nil, errRunbookInput
	}
	set, err := repo.FindWorkerAuthByWorkerId(ctx, workerId)
	if err != nil || set == nil || set.Current == nil {
		return nil, errRunbookInput
	}
	info, err := types.LoadNodeInformation(ctx, repo, set.Current.WorkerKeyIdentifier)
	if err != nil || info == nil {
		return nil, errRunbookInput
	}
	out, err := nodeenrollment.EncryptMessage(ctx, msg, info)
	if err != nil {
		return nil, errRunbookInput
	}
	return out, nil
}

var errRunbookInput = errors.E(context.Background(), errors.WithCode(errors.Encrypt), errors.WithMsg("the runbook run could not be encrypted"))

func newRunbookProtocolContext(
	sess *session.Session,
	next SshProtocolContextFunc,
	runs runbookRuns,
	fetcher source.Fetcher,
	encrypt func(context.Context, string, proto.Message) ([]byte, error),
) SshProtocolContextFunc {
	return func(
		ctx context.Context,
		sessions *session.Repository,
		servers *server.Repository,
		workerAuth common.WorkerAuthRepoStorageFactory,
		req *pbs.AuthorizeConnectionRequest,
		route []string,
		connectionId string,
		ext intglobals.ControllerExtension,
	) (*anypb.Any, error) {
		const op = "handlers.newRunbookProtocolContext"
		refused := errors.New(ctx, errors.InvalidParameter, op, "the runbook run of this session can not start")
		if sess == nil || req.GetSessionId() != sess.PublicId {
			return nil, refused
		}
		has, err := runs.HasRun(ctx, sess.PublicId)
		if err != nil {
			return nil, refused
		}
		base, err := next(ctx, sessions, servers, workerAuth, req, route, connectionId, ext)
		if !has {
			return base, err
		}
		refuse := func() (*anypb.Any, error) {
			// Best effort: the connection is refused either way.
			_ = runs.Refused(ctx, sess.PublicId)
			return nil, refused
		}
		if err != nil {
			return refuse()
		}
		// A run needs the ssh handler, which enforces it. A plain relay would
		// give the client a shell. Checked before the approval is used up.
		input := &pbs.SshSessionInput{}
		if base == nil || !base.MessageIs(input) || base.UnmarshalTo(input) != nil || req.GetWorkerId() == "" || encrypt == nil {
			return refuse()
		}
		approvalId, runReq, err := runs.Start(ctx, sess.PublicId, connectionId, req.GetWorkerId())
		if err != nil {
			return refuse()
		}
		out, _, err := dispatch.SessionInput(ctx, fetcher, func(ctx context.Context, m proto.Message) ([]byte, error) {
			return encrypt(ctx, req.GetWorkerId(), m)
		}, dispatch.Request{ApprovalID: approvalId, Run: runReq, Session: input})
		if err != nil {
			return refuse()
		}
		return out, nil
	}
}
