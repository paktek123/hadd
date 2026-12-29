// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"fmt"

	"github.com/paktek123/hadd/internal/daemon/worker/observe"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session/observation"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	observationOp = event.Op("worker.recordObservation")
	// observationOperation names these events in the request of an audit event.
	observationOperation = "session-observation"
)

var errObservationAudit = errors.New("observation: the audit event could not be written")

// askController confirms an observer with the controller, over the
// authenticated connection of the worker.
func (w *Worker) askController(ctx context.Context, presented string) (observe.Authorization, error) {
	var none observe.Authorization
	info := w.LastRoutingInfoSuccess()
	conn := w.GrpcClientConn.Load()
	if info == nil || info.GetWorkerId() == "" || conn == nil {
		return none, errors.New("observation: not connected to a controller")
	}
	resp, err := pbs.NewSessionServiceClient(conn).ConfirmObservation(ctx, &pbs.ConfirmObservationRequest{
		ObservationToken: presented,
		WorkerId:         info.GetWorkerId(),
	})
	switch {
	case status.Code(err) == codes.PermissionDenied:
		return none, fmt.Errorf("%w by the controller", observation.ErrRefused)
	case err != nil:
		return none, errors.New("observation: the controller could not be asked")
	case resp.GetExpirationTime() == nil:
		return none, errors.New("observation: the controller gave no expiry")
	}
	return observe.Authorization{
		SessionId: resp.GetSessionId(),
		UserId:    resp.GetUserId(),
		Role:      observation.Role(resp.GetRole()),
		Expiry:    resp.GetExpirationTime().AsTime(),
	}, nil
}

// recordObservation writes the audit event of an observation. It fails when
// audit events are disabled, since nobody watches without a record of it.
func recordObservation(ctx context.Context, e observation.Event) error {
	if err := e.Validate(); err != nil {
		return err
	}
	eventer, ok := event.EventerFromContext(ctx)
	if !ok || eventer == nil {
		eventer = event.SysEventer()
	}
	if eventer == nil || !eventer.AuditEnabled() {
		return errObservationAudit
	}
	id, err := event.NewId(event.IdPrefix)
	if err != nil {
		return errObservationAudit
	}
	if err := event.WriteAudit(ctx, observationOp,
		event.WithId(id),
		event.WithRequestInfo(&event.RequestInfo{EventId: id}),
		event.WithFlush(),
		event.WithRequest(&event.Request{
			Operation: observationOperation,
			Details: &pbs.ObservationAudit{
				SessionId: e.SessionId,
				UserId:    e.UserId,
				Role:      string(e.Role),
				EventType: string(e.Type),
				Reason:    string(e.Reason),
			},
		}),
	); err != nil {
		return errObservationAudit
	}
	return nil
}
