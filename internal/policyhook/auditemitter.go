// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package policyhook

import (
	"context"

	"github.com/paktek123/hadd/internal/event"
	"google.golang.org/protobuf/types/known/structpb"
)

// AuditEmitter writes one audit event per decision through the event system.
// The event carries ids, the decision, the reason and the latency only: never
// request or response bodies, URLs or secrets. A write failure is returned so
// the hook denies (fail closed).
type AuditEmitter struct{}

// Emit implements Emitter.
func (AuditEmitter) Emit(ctx context.Context, e Event) error {
	details, err := structpb.NewStruct(map[string]any{
		"request_id":    e.RequestID,
		"principal_id":  e.PrincipalID,
		"target_id":     e.TargetID,
		"authorizer_id": e.AuthorizerID,
		"decision":      e.Decision.String(),
		"reason":        string(e.Reason),
		"latency_ms":    float64(e.Latency.Milliseconds()),
	})
	if err != nil {
		return err
	}
	opts := []event.Option{event.WithFlush()}
	// The decision is its own record. Under the API request's event id it would
	// be composed into that request's record and replace the original request.
	// Request id, path and client ip are kept so the two can be correlated.
	if info, ok := event.RequestInfoFromContext(ctx); ok {
		id, err := event.NewId("e")
		if err != nil {
			return err
		}
		own := *info
		own.EventId = id
		opts = append(opts, event.WithRequestInfo(&own), event.WithId(id))
	}
	return event.WriteAudit(ctx, "policyhook.decision", append(opts, event.WithRequest(&event.Request{
		// Operation is a public audit field, so the decision and reason stay
		// readable; the ids in Details follow the audit redaction config.
		Operation: "authorize-session/" + e.Decision.String() + "/" + string(e.Reason),
		Details:   details,
	}))...)
}
