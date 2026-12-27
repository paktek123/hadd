// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package decide applies an approve or deny that arrived through a chat
// callback, after the message was authenticated and the chat user mapped to a
// hadd user (docs/rfc/notifications.md). It reads that user's authority at the
// time of the call, records the callback before anything changes, and leaves
// every approval rule to the access request service.
//
// It is a library: nothing outside tests imports it, so no chat message can
// decide a request.
package decide

import (
	"context"
	"errors"

	"github.com/paktek123/hadd/internal/accessrequest"
)

// Errors returned by Apply. They do not say which check failed.
var (
	ErrConfig  = errors.New("decide: not fully configured")
	ErrInvalid = errors.New("decide: invalid decision")
	ErrRefused = errors.New("decide: the decision is not permitted")
	ErrAudit   = errors.New("decide: the callback could not be audited; nothing changed")
)

// Call is one authenticated and mapped callback.
type Call struct {
	Callback  string // configured callback name
	Provider  string
	UserID    string // hadd user id from the administrator's mapping
	RequestID string
	Approve   bool
}

// Record is what gets audited: ids and fixed words only.
type Record struct {
	Callback, Provider, UserID, RequestID string
	Decision                              string // "approve" or "deny"
	Outcome                               string // "attempted" or "refused"
}

// Service is the part of *accessrequest.Service used here.
type Service interface {
	Approve(ctx context.Context, actor accessrequest.Actor, id string) (accessrequest.Request, error)
	Deny(ctx context.Context, actor accessrequest.Actor, id string) (accessrequest.Request, error)
}

// Decider applies callbacks. Every field is required.
type Decider struct {
	Service Service
	// Actor returns the user's authority over the request, read now, by the
	// same rules as the API: CanApprove only from an explicit approve grant at
	// the request's scope. It must fail for a user who no longer exists or is
	// deactivated, and for a request it cannot find.
	Actor func(ctx context.Context, userID, requestID string) (accessrequest.Actor, error)
	// Audit writes the callback record.
	Audit func(ctx context.Context, r Record) error
}

// Apply approves or denies the request as the mapped user. The record with
// outcome "attempted" is written before the service is called; the service
// audits the transition itself.
func (d *Decider) Apply(ctx context.Context, c Call) error {
	if d == nil || d.Service == nil || d.Actor == nil || d.Audit == nil {
		return ErrConfig
	}
	if c.Callback == "" || c.Provider == "" || c.UserID == "" || c.RequestID == "" {
		return ErrInvalid
	}
	rec := Record{
		Callback: c.Callback, Provider: c.Provider, UserID: c.UserID, RequestID: c.RequestID,
		Decision: "deny", Outcome: "attempted",
	}
	if c.Approve {
		rec.Decision = "approve"
	}
	refuse := func() error {
		rec.Outcome = "refused"
		if d.Audit(ctx, rec) != nil {
			return ErrAudit
		}
		return ErrRefused
	}
	actor, err := d.Actor(ctx, c.UserID, c.RequestID)
	if err != nil || actor.Id != c.UserID {
		return refuse()
	}
	if d.Audit(ctx, rec) != nil {
		return ErrAudit
	}
	if c.Approve {
		_, err = d.Service.Approve(ctx, actor, c.RequestID)
	} else {
		_, err = d.Service.Deny(ctx, actor, c.RequestID)
	}
	if err != nil {
		return refuse()
	}
	return nil
}
