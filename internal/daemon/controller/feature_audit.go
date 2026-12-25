// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"

	"github.com/paktek123/hadd/internal/event"
)

// writeFeatureAudit writes one audit event for a fork feature and returns the
// write error, so the caller can refuse an operation it cannot record. The
// record goes into the public operation field, which audit redaction keeps:
// callers must pass opaque ids, fixed words and timestamps only.
//
// The record is its own event. Under the API request's event id it would be
// composed into that request's record and replace the original request.
// Request id, path and client ip are kept so the two can be correlated.
func writeFeatureAudit(ctx context.Context, caller event.Op, operation string) error {
	opts := []event.Option{event.WithFlush()}
	if info, ok := event.RequestInfoFromContext(ctx); ok {
		id, err := event.NewId("e")
		if err != nil {
			return err
		}
		own := *info
		own.EventId = id
		opts = append(opts, event.WithRequestInfo(&own), event.WithId(id))
	}
	return event.WriteAudit(ctx, caller, append(opts, event.WithRequest(&event.Request{Operation: operation}))...)
}
