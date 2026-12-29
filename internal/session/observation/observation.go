// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package observation holds the rules for who may observe or moderate a live
// session and the audit record of what happened, as set out in
// docs/rfc/live-sessions.md. Nothing calls Allow yet.
package observation

import (
	"errors"
	"fmt"
)

// Role is what a user asks to be on someone's session.
type Role string

const (
	// Observer watches the output.
	Observer Role = "observe"
	// Moderator watches, counts as the moderator and may terminate.
	Moderator Role = "moderate"
)

// Reason says why a request was refused or an observer left. It is one of a
// fixed set, so that an audit record can never carry other text.
type Reason string

const (
	ReasonNone             Reason = ""
	ReasonInvalidRequest   Reason = "invalid_request"
	ReasonNotGranted       Reason = "not_granted"
	ReasonOwnSession       Reason = "own_session"
	ReasonNotLive          Reason = "session_not_live"
	ReasonNotRecorded      Reason = "session_not_recorded"
	ReasonNotMasked        Reason = "masking_not_guaranteed"
	ReasonNoModerator      Reason = "no_moderator"
	ReasonLeft             Reason = "left"
	ReasonSessionEnded     Reason = "session_ended"
	ReasonExpired          Reason = "authorization_expired"
	ReasonLagged           Reason = "too_slow"
	ReasonGrantRemoved     Reason = "grant_removed"
	ReasonWorkerLost       Reason = "worker_lost"
	ReasonTooManyObservers Reason = "too_many_observers"
)

// ErrRefused is wrapped by every refusal of Allow.
var ErrRefused = errors.New("observation refused")

// Request is the facts a decision is made from. Every field must be
// established by the controller. The zero value of each refuses.
type Request struct {
	Role Role
	// UserId asks to join the session of SessionUserId.
	UserId        string
	SessionUserId string
	// Granted is true when the user's grants allow the action named by Role on
	// this session.
	Granted bool
	// Live is true while the session is pending or active.
	Live bool
	// Recorded is true when the session is recorded.
	Recorded bool
	// MaskingHonored is true when the observer gets the same masked output as
	// the user, which includes a session that needs no masking.
	MaskingHonored bool
}

// Allow returns nil when the user may join. Otherwise the reason says why not.
func Allow(r Request) (Reason, error) {
	reason := ReasonNone
	switch {
	case (r.Role != Observer && r.Role != Moderator) || r.UserId == "" || r.SessionUserId == "":
		reason = ReasonInvalidRequest
	case !r.Granted:
		reason = ReasonNotGranted
	case r.UserId == r.SessionUserId:
		reason = ReasonOwnSession
	case !r.Live:
		reason = ReasonNotLive
	case !r.Recorded:
		reason = ReasonNotRecorded
	case !r.MaskingHonored:
		reason = ReasonNotMasked
	default:
		return ReasonNone, nil
	}
	return reason, fmt.Errorf("%w: %s", ErrRefused, reason)
}
