// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/errors"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	intglobals "github.com/paktek123/hadd/internal/globals"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"google.golang.org/protobuf/types/known/anypb"
)

// newPlainRelayInput builds the explicit plain-relay session input.
func newPlainRelayInput(sessionId, connectionId string) (*anypb.Any, error) {
	return anypb.New(&pbs.PlainRelaySessionInput{
		SessionId:    sessionId,
		ConnectionId: connectionId,
	})
}

// plainRelayFallback wraps the hook of a target type that needs nothing
// enforced (tcp, rdp). When next gives no context, the session gets the
// explicit plain-relay input. A context or an error from next is kept.
func plainRelayFallback(next ProtocolContextFunc) ProtocolContextFunc {
	return func(
		ctx context.Context,
		sessRepo *session.Repository,
		serverRepo *server.Repository,
		workerAuthFactory common.WorkerAuthRepoStorageFactory,
		req *pbs.AuthorizeConnectionRequest,
		workerKeyIds []string,
		connectionId string,
		ext intglobals.ControllerExtension,
	) (*anypb.Any, error) {
		const op = "handlers.plainRelayFallback"
		pc, err := next(ctx, sessRepo, serverRepo, workerAuthFactory, req, workerKeyIds, connectionId, ext)
		if err != nil || pc != nil {
			return pc, err
		}
		pc, err = newPlainRelayInput(req.GetSessionId(), connectionId)
		if err != nil {
			return nil, errors.New(ctx, errors.Internal, op, "plain relay session input could not be built")
		}
		return pc, nil
	}
}
