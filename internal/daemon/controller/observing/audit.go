// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observing

import (
	"context"

	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session/observation"
)

const terminationOp = event.Op("observing.RecordTermination")

// RecordTermination writes the audit event of a moderator ending a session.
func RecordTermination(ctx context.Context, sessionId, userId string) error {
	e := observation.Event{Type: observation.Terminated, SessionId: sessionId, UserId: userId, Role: observation.Moderator}
	if err := e.Validate(); err != nil {
		return err
	}
	id, err := event.NewId(event.IdPrefix)
	if err != nil {
		return err
	}
	return event.WriteAudit(ctx, terminationOp,
		event.WithId(id),
		event.WithRequestInfo(&event.RequestInfo{EventId: id}),
		event.WithFlush(),
		event.WithRequest(&event.Request{
			Operation: "session-observation",
			Details: &pbs.ObservationAudit{
				SessionId: e.SessionId,
				UserId:    e.UserId,
				Role:      string(e.Role),
				EventType: string(e.Type),
			},
		}),
	)
}
