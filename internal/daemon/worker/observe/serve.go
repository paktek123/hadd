// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe

import (
	"context"
	"errors"
	"time"

	"github.com/paktek123/hadd/internal/session/observation"
)

// Authorization is what the controller vouches for about one observer.
type Authorization struct {
	// SessionId is the only session the observer may watch.
	SessionId string
	// UserId is the observer, for the audit events.
	UserId string
	// Role is what the observer came as. It does not change over one
	// observation.
	Role observation.Role
	// Expiry is when the authorization stops being valid.
	Expiry time.Time
	// ModerationRequired is set when the session needs an attached moderator.
	ModerationRequired bool
}

// Confirmer asks the controller, over the authenticated channel of the worker,
// whether what an observer presented still allows watching. It returns an error
// wrapping observation.ErrRefused when the controller says no, and any other
// error when the controller could not be asked. attached says that the
// observer is receiving output.
type Confirmer func(ctx context.Context, presented string, attached bool) (Authorization, error)

// Recorder writes the audit event of an observation. It returns an error when
// the event was not written.
type Recorder func(ctx context.Context, e observation.Event) error

// Sender delivers output to an observer. It must give up when ctx is done.
type Sender func(ctx context.Context, p []byte) error

// Serve sends the output of one session to one observer until it has to stop,
// and returns why. Nothing is sent before the controller has confirmed the
// observer, and the controller is asked again every recheck: an observer it no
// longer confirms, for whatever reason, is dropped.
//
// Nothing is sent either until record has written that the observer attached.
//
// attached reports whether the observer was ever subscribed, so that a caller
// can tell a refusal from a departure.
func Serve(ctx context.Context, r *Registry, confirm Confirmer, record Recorder, presented string, recheck time.Duration, send Sender) (reason observation.Reason, attached bool) {
	if r == nil || confirm == nil || record == nil || send == nil || presented == "" || recheck <= 0 {
		return observation.ReasonInvalidRequest, false
	}
	var auth Authorization
	var confirmed time.Time
	var subscribed bool
	// A moderator who was dropped is no longer attached. The channel stays nil
	// for anyone else.
	var dropped <-chan struct{}
	behind := func() bool {
		select {
		case <-dropped:
			return true
		default:
			return false
		}
	}
	// check asks the controller and returns why the observer must go, or
	// ReasonNone.
	check := func() observation.Reason {
		asked := time.Now()
		cctx, cancel := context.WithTimeout(ctx, recheck)
		defer cancel()
		a, err := confirm(cctx, presented, subscribed && !behind())
		switch {
		case ctx.Err() != nil:
			return observation.ReasonLeft
		case errors.Is(err, observation.ErrRefused) && confirmed.IsZero():
			return observation.ReasonNotGranted
		case errors.Is(err, observation.ErrRefused):
			return observation.ReasonGrantRemoved
		case err != nil:
			return observation.ReasonWorkerLost
		case (a.Role != observation.Observer && a.Role != observation.Moderator) || (!confirmed.IsZero() && a.Role != auth.Role):
			return observation.ReasonNotGranted
		case a.SessionId == "" || a.UserId == "" || (!confirmed.IsZero() && a.UserId != auth.UserId) || (!confirmed.IsZero() && a.SessionId != auth.SessionId):
			return observation.ReasonNotGranted
		case !a.Expiry.After(time.Now()):
			return observation.ReasonExpired
		}
		auth, confirmed = a, asked
		return observation.ReasonNone
	}
	if reason := check(); reason != observation.ReasonNone {
		return reason, false
	}
	b, ok := r.Lookup(auth.SessionId)
	if !ok {
		return observation.ReasonNotLive, false
	}
	o, err := b.Subscribe()
	switch {
	case errors.Is(err, ErrTooManyObservers):
		return observation.ReasonTooManyObservers, false
	case err != nil:
		return observation.ReasonNotLive, false
	}
	defer o.Close()

	event := observation.Event{Type: observation.Attached, SessionId: auth.SessionId, UserId: auth.UserId, Role: auth.Role}
	if err := record(ctx, event); err != nil {
		return observation.ReasonWorkerLost, false
	}
	defer func() {
		event.Type, event.Reason = observation.Detached, reason
		// Written after the observer has gone too. The attach event is already
		// on record if this one can not be written.
		_ = record(context.WithoutCancel(ctx), event)
	}()
	subscribed = true
	if auth.Role == observation.Moderator {
		dropped = o.Dropped()
	}
	// The controller counts a moderator from when it hears that they are
	// watching, so it is told at once.
	if auth.Role == observation.Moderator {
		if reason := check(); reason != observation.ReasonNone {
			return reason, true
		}
		if auth.ModerationRequired {
			release := r.Moderate(auth.SessionId)
			defer release()
			// Not left to the loop below, which may be busy sending.
			done := make(chan struct{})
			defer close(done)
			go func() {
				select {
				case <-o.Dropped():
					release()
				case <-done:
				}
			}()
		}
	}

	tick := time.NewTicker(recheck)
	defer tick.Stop()
	expired := time.NewTimer(time.Until(auth.Expiry))
	defer expired.Stop()
	for {
		select {
		case <-ctx.Done():
			return observation.ReasonLeft, true
		case <-dropped:
			return observation.ReasonLagged, true
		case <-expired.C:
			return observation.ReasonExpired, true
		case <-tick.C:
			if reason := check(); reason != observation.ReasonNone {
				return reason, true
			}
			expired.Reset(time.Until(auth.Expiry))
		case p, open := <-o.C():
			if !open {
				if o.Lagged() {
					return observation.ReasonLagged, true
				}
				return observation.ReasonSessionEnded, true
			}
			// select picks at random among ready cases, so the limits are
			// checked again before anything leaves the worker.
			if behind() {
				return observation.ReasonLagged, true
			}
			if time.Since(confirmed) >= recheck {
				if reason := check(); reason != observation.ReasonNone {
					return reason, true
				}
				expired.Reset(time.Until(auth.Expiry))
			}
			if !auth.Expiry.After(time.Now()) {
				return observation.ReasonExpired, true
			}
			if reason := deliver(ctx, send, p, recheck, auth.Expiry); reason != observation.ReasonNone {
				return reason, true
			}
		}
	}
}

// deliver sends one piece of output. A send that blocks is cut off, so that a
// stuck observer can not outlive the checks in Serve.
func deliver(ctx context.Context, send Sender, p []byte, limit time.Duration, expiry time.Time) observation.Reason {
	sctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	sctx, cancelExpiry := context.WithDeadline(sctx, expiry)
	defer cancelExpiry()
	err := send(sctx, p)
	switch {
	case ctx.Err() != nil:
		return observation.ReasonLeft
	case !expiry.After(time.Now()):
		return observation.ReasonExpired
	case sctx.Err() != nil:
		return observation.ReasonLagged
	case err != nil:
		return observation.ReasonLeft
	}
	return observation.ReasonNone
}
