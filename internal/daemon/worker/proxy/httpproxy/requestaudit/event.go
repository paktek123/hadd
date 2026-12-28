// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package requestaudit

import (
	"context"
	"errors"

	"github.com/paktek123/hadd/internal/event"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
)

const (
	op = event.Op("requestaudit.Write")
	// operation names the events in the request of an audit event.
	operation = "http-request"
)

var (
	// ErrAuditDisabled means there are no audit events, and an http session
	// does not run without them.
	ErrAuditDisabled = errors.New("request audit: audit events are disabled, and http sessions need them")
	errNoEventer     = errors.New("request audit: no eventer")
	errWrite         = errors.New("request audit: cannot write the audit event")
)

// eventer returns the eventer that event.WriteAudit would use.
func eventer(ctx context.Context) (*event.Eventer, error) {
	if ctx == nil {
		return nil, errNoEventer
	}
	if e, ok := event.EventerFromContext(ctx); ok && e != nil {
		return e, nil
	}
	if e := event.SysEventer(); e != nil {
		return e, nil
	}
	return nil, errNoEventer
}

// Check returns an error when an http session must not start.
func Check(ctx context.Context) error {
	e, err := eventer(ctx)
	if err != nil {
		return err
	}
	if !e.AuditEnabled() {
		return ErrAuditDisabled
	}
	return nil
}

// Write writes r as an audit event of its own, flushed at once. It fails when
// audit events are disabled, since WriteAudit would succeed without writing.
func Write(ctx context.Context, r Record) error {
	if err := Check(ctx); err != nil {
		return err
	}
	id, err := event.NewId(event.IdPrefix)
	if err != nil {
		return errWrite
	}
	if err := event.WriteAudit(ctx, op,
		event.WithId(id),
		event.WithRequestInfo(&event.RequestInfo{EventId: id}),
		event.WithFlush(),
		event.WithRequest(&event.Request{
			Operation: operation,
			Details: &services.HttpRequestAudit{
				SessionId:     r.SessionId,
				ConnectionId:  r.ConnectionId,
				Method:        r.Method,
				PathPrefix:    r.PathPrefix,
				Status:        int32(r.Status),
				RequestBytes:  r.RequestBytes,
				ResponseBytes: r.ResponseBytes,
			},
		}),
	); err != nil {
		return errWrite
	}
	return nil
}
