// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe

import (
	"context"
	"errors"
	"sync/atomic"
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

// DefaultModeratorLag is how long a required moderator may be behind the
// session before they stop counting as watching.
const DefaultModeratorLag = 5 * time.Second

// ServeOption changes what Serve does for a required moderator.
type ServeOption func(*serveOptions)

type serveOptions struct {
	receipt func(context.Context) error
	lag     time.Duration
	size    func(context.Context, Size) error
}

// WithSizes gives a way to tell the observer the size of the terminal. It is
// held to the same checks and time limits as output.
func WithSizes(size func(context.Context, Size) error) ServeOption {
	return func(o *serveOptions) { o.size = size }
}

// WithReceipt gives a way to learn that the observer has received everything
// sent so far, such as a websocket ping. Without it, output counts as received
// once it is sent.
func WithReceipt(receipt func(context.Context) error) ServeOption {
	return func(o *serveOptions) { o.receipt = receipt }
}

// WithModeratorLag replaces DefaultModeratorLag.
func WithModeratorLag(lag time.Duration) ServeOption {
	return func(o *serveOptions) { o.lag = lag }
}

// watchLag drops a moderator who falls more than lag behind. sent counts the
// chunks sent to them, and more says that it grew. It returns when done is
// closed.
func watchLag(ctx context.Context, o *Observer, opts serveOptions, sent *atomic.Int64, more <-chan struct{}, done <-chan struct{}) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		tick := time.NewTicker(max(opts.lag/10, time.Millisecond))
		defer tick.Stop()
		for {
			select {
			case <-done:
				cancel()
				return
			case <-tick.C:
				o.dropIfBehind(opts.lag)
			}
		}
	}()
	var received int64
	for {
		select {
		case <-done:
			return
		case <-more:
		}
		n := sent.Load()
		if opts.receipt != nil {
			rctx, stop := context.WithTimeout(ctx, opts.lag)
			err := opts.receipt(rctx)
			stop()
			if err != nil {
				// Left owed, so the moderator is dropped for it.
				continue
			}
		}
		o.received(int(n - received))
		received = n
	}
}

// Serve sends the output of one session to one observer until it has to stop,
// and returns why. Nothing is sent before the controller has confirmed the
// observer, and the controller is asked again every recheck: an observer it no
// longer confirms, for whatever reason, is dropped.
//
// Nothing is sent either until record has written that the observer attached.
//
// attached reports whether the observer was ever subscribed, so that a caller
// can tell a refusal from a departure.
func Serve(ctx context.Context, r *Registry, confirm Confirmer, record Recorder, presented string, recheck time.Duration, send Sender, opt ...ServeOption) (reason observation.Reason, attached bool) {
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
	opts := serveOptions{lag: DefaultModeratorLag}
	for _, f := range opt {
		f(&opts)
	}
	// Only a moderator the session depends on is held to the lag limit.
	tracked := auth.Role == observation.Moderator && auth.ModerationRequired
	o, err := b.subscribe(tracked)
	switch {
	case errors.Is(err, ErrTooManyObservers):
		return observation.ReasonTooManyObservers, false
	case err != nil:
		return observation.ReasonNotLive, false
	}
	defer o.Close()
	var sent atomic.Int64
	more := make(chan struct{}, 1)
	if tracked {
		done := make(chan struct{})
		defer close(done)
		go watchLag(ctx, o, opts, &sent, more, done)
	}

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

	var sizes <-chan Size
	if opts.size != nil {
		sizes = o.Sizes()
	}
	sendSize := func(s Size) observation.Reason {
		return deliver(ctx, func(ctx context.Context, _ []byte) error { return opts.size(ctx, s) }, nil, recheck, auth.Expiry)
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
		case s := <-sizes:
			if reason := sendSize(s); reason != observation.ReasonNone {
				return reason, true
			}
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
			// A size that is waiting goes first, so that the output after it is
			// drawn on a screen of that size.
			select {
			case s := <-sizes:
				if reason := sendSize(s); reason != observation.ReasonNone {
					return reason, true
				}
			default:
			}
			if reason := deliver(ctx, send, p, recheck, auth.Expiry); reason != observation.ReasonNone {
				return reason, true
			}
			sent.Add(1)
			select {
			case more <- struct{}{}:
			default:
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
