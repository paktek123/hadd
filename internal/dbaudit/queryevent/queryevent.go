// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package queryevent writes query audit records as audit events. A database
// session is refused when audit events are disabled, unless the operator has
// allowed unaudited sessions. No setting does that yet: nothing calls this
// package.
package queryevent

import (
	"context"
	"errors"

	"github.com/paktek123/hadd/internal/dbaudit/queryaudit"
	"github.com/paktek123/hadd/internal/event"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
)

const (
	op = event.Op("queryevent.Write")
	// operation names the events in the request of an audit event.
	operation = "database-query"
)

var (
	// ErrAuditDisabled means the session needs audit events and there are none.
	ErrAuditDisabled = errors.New("audit events are disabled, and unaudited database sessions are not allowed")
	errNoEventer     = errors.New("no eventer to write the query audit event")
	errWrite         = errors.New("cannot write the query audit event")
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

// Check returns an error when a database session must not start.
// allowUnaudited is the operator's choice to run sessions while audit events
// are disabled. It is false by default.
func Check(ctx context.Context, allowUnaudited bool) error {
	e, err := eventer(ctx)
	if err != nil {
		return err
	}
	if !e.AuditEnabled() && !allowUnaudited {
		return ErrAuditDisabled
	}
	return nil
}

// Auditor returns the function that writes the records of a session. It fails
// when a record cannot be written, whatever allowUnaudited says: the setting
// only covers audit events that are disabled.
func Auditor(allowUnaudited bool) func(context.Context, queryaudit.Record) error {
	return func(ctx context.Context, r queryaudit.Record) error {
		e, err := eventer(ctx)
		if err != nil {
			return err
		}
		if !e.AuditEnabled() {
			if allowUnaudited {
				return nil
			}
			return ErrAuditDisabled
		}
		id, err := event.NewId(event.IdPrefix)
		if err != nil {
			return errWrite
		}
		// Each record is an event of its own, flushed at once.
		if err := event.WriteAudit(ctx, op,
			event.WithId(id),
			event.WithRequestInfo(&event.RequestInfo{EventId: id}),
			event.WithFlush(),
			event.WithRequest(&event.Request{
				Operation: operation,
				Details: &services.DatabaseQueryAudit{
					SessionId:      r.SessionId,
					ConnectionId:   r.ConnectionId,
					Protocol:       r.Protocol,
					Command:        r.Command,
					StatementVerb:  r.Verb,
					StatementBytes: int64(r.Bytes),
					Outcome:        r.Outcome,
					ErrorCode:      r.ErrorCode,
					RuleId:         r.RuleId,
				},
			}),
		); err != nil {
			return errWrite
		}
		return nil
	}
}
