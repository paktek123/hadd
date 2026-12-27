// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package decide applies an approve or deny that arrived through a chat
// callback, after the message was authenticated and the chat user mapped to a
// hadd user (docs/rfc/notifications.md). It reads that user's authority at the
// time of the call, requires the same explicit grant for the action that the
// API requires, records the callback before anything changes, and leaves every
// other approval rule to the access request service.
//
// It is a library: nothing outside tests imports it, so no chat message can
// decide a request.
package decide

import (
	"context"
	"errors"

	"github.com/paktek123/hadd/internal/accessrequest"
	"github.com/paktek123/hadd/internal/types/action"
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
	Reason                                string // one of the Reason constants, or empty
}

// Why a callback was refused.
const (
	ReasonNoAuthority  = "no_authority"    // the user's authority could not be read
	ReasonNotPermitted = "not_permitted"   // no explicit grant for the action
	ReasonService      = "service_refused" // the access request service returned an error
)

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
	// Allowed reports whether the user holds an explicit grant for act
	// (action.Approve or action.Deny) on access requests at the request's
	// scope, as the API checks before it calls the service. The service alone
	// does not check the deny grant.
	Allowed func(ctx context.Context, userID, requestID string, act action.Type) bool
	// Audit writes the callback record.
	Audit func(ctx context.Context, r Record) error
}

// Apply approves or denies the request as the mapped user. The record with
// outcome "attempted" is written before the service is called; the service
// audits the transition itself.
func (d *Decider) Apply(ctx context.Context, c Call) error {
	if d == nil || d.Service == nil || d.Actor == nil || d.Allowed == nil || d.Audit == nil {
		return ErrConfig
	}
	if c.Callback == "" || c.Provider == "" || c.UserID == "" || c.RequestID == "" {
		return ErrInvalid
	}
	rec := Record{
		Callback: c.Callback, Provider: c.Provider, UserID: c.UserID, RequestID: c.RequestID,
		Decision: "deny", Outcome: "attempted",
	}
	act := action.Deny
	if c.Approve {
		rec.Decision, act = "approve", action.Approve
	}
	refuse := func(reason string) error {
		rec.Outcome, rec.Reason = "refused", reason
		if d.Audit(ctx, rec) != nil {
			return ErrAudit
		}
		return ErrRefused
	}
	actor, err := d.Actor(ctx, c.UserID, c.RequestID)
	if err != nil || actor.Id != c.UserID {
		return refuse(ReasonNoAuthority)
	}
	if !d.Allowed(ctx, c.UserID, c.RequestID, act) {
		return refuse(ReasonNotPermitted)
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
		return refuse(ReasonService)
	}
	return nil
}
