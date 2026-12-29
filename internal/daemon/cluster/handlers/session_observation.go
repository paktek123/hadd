// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"

	"github.com/paktek123/hadd/internal/daemon/controller/observing"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session/observation"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// SetObserving lets workers confirm observers.
func (ws *workerServiceServer) SetObserving(s *observing.Service) {
	ws.observing = s
}

// ConfirmObservation tells a worker whether the token an observer presented
// still allows watching a session the worker serves.
func (ws *workerServiceServer) ConfirmObservation(ctx context.Context, req *pbs.ConfirmObservationRequest) (*pbs.ConfirmObservationResponse, error) {
	const op = "handlers.(workerServiceServer).ConfirmObservation"
	if ws.observing == nil {
		return nil, status.Error(codes.PermissionDenied, "observation refused")
	}
	c, err := ws.observing.Confirm(ctx, req.GetObservationToken(), req.GetWorkerId(), req.GetAttached())
	switch {
	case errors.Is(err, observation.ErrRefused):
		return nil, status.Error(codes.PermissionDenied, "observation refused")
	case err != nil:
		event.WriteError(ctx, op, err, event.WithInfoMsg("error confirming an observer"))
		return nil, status.Error(codes.Internal, "error confirming the observer")
	}
	return &pbs.ConfirmObservationResponse{
		SessionId:          c.SessionId,
		UserId:             c.UserId,
		Role:               string(c.Role),
		ModerationRequired: c.ModerationRequired,
		ExpirationTime:     timestamppb.New(c.Expiry),
	}, nil
}
