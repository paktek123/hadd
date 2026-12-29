// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimhttp

import (
	"fmt"
	"strings"

	"github.com/paktek123/hadd/internal/event"
)

// writeAudit records a change in the audit log: ids and attribute names, never
// values. It goes into the operation field, which redaction keeps. The record
// is its own event: under the request's event id it would be composed into the
// request's record. The change is already stored, so a failed write is logged.
func (q *request) writeAudit(kind, id string, changed []string) {
	const op = "scimhttp.(request).writeAudit"
	ctx := q.r.Context()
	opts := []event.Option{event.WithFlush(), event.WithRequest(&event.Request{
		Operation: fmt.Sprintf("scim-change source=%s token=%s %s=%s changed=%s",
			q.source, q.tokenId, kind, id, strings.Join(changed, ",")),
	})}
	if info, ok := event.RequestInfoFromContext(ctx); ok {
		eventId, err := event.NewId("e")
		if err != nil {
			event.WriteError(ctx, op, err)
			return
		}
		own := *info
		own.EventId = eventId
		opts = append(opts, event.WithRequestInfo(&own), event.WithId(eventId))
	}
	if err := event.WriteAudit(ctx, op, opts...); err != nil {
		event.WriteError(ctx, op, err)
	}
}
