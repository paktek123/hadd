// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package samlhttp

import (
	"context"
	stderrors "errors"

	"github.com/paktek123/hadd/internal/auth/saml/samllogin"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
)

// writeAudit records a step of a browser login in the audit log: ids and fixed
// texts, never anything the browser or the identity provider sent. It goes into
// the operation field, which redaction keeps. The record is its own event:
// under the request's event id it would be composed into the request's record.
func writeAudit(ctx context.Context, operation string) error {
	const op = "samlhttp.writeAudit"
	opts := []event.Option{event.WithFlush(), event.WithRequest(&event.Request{Operation: operation})}
	if info, ok := event.RequestInfoFromContext(ctx); ok {
		eventId, err := event.NewId("e")
		if err != nil {
			return errors.Wrap(ctx, err, op)
		}
		own := *info
		own.EventId = eventId
		opts = append(opts, event.WithRequestInfo(&own), event.WithId(eventId))
	}
	if err := event.WriteAudit(ctx, op, opts...); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	return nil
}

// refusalCause returns the fixed text of a refusal, without what wrapped it.
func refusalCause(err error) string {
	for {
		next := stderrors.Unwrap(err)
		if next == nil || next == samllogin.ErrRefused {
			return err.Error()
		}
		err = next
	}
}
