// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observation

import (
	"errors"
	"slices"
)

// EventType is what happened.
type EventType string

const (
	Attached          EventType = "observer_attached"
	Detached          EventType = "observer_detached"
	Terminated        EventType = "session_terminated_by_moderator"
	ConnectionRefused EventType = "connection_refused"
)

// Event is the audit record. It carries ids and a fixed reason, never session
// content.
type Event struct {
	Type      EventType `json:"type"`
	SessionId string    `json:"session_id"`
	UserId    string    `json:"user_id,omitempty"`
	Role      Role      `json:"role,omitempty"`
	Reason    Reason    `json:"reason,omitempty"`
}

var reasons = []Reason{
	ReasonNone, ReasonInvalidRequest, ReasonNotGranted, ReasonOwnSession, ReasonNotLive,
	ReasonNotRecorded, ReasonNotMasked, ReasonNoModerator, ReasonLeft, ReasonSessionEnded,
	ReasonExpired, ReasonLagged, ReasonGrantRemoved, ReasonWorkerLost,
	ReasonTooManyObservers,
}

// Known reports whether r is one of the fixed reasons.
func (r Reason) Known() bool {
	return slices.Contains(reasons, r)
}

// Validate refuses an event that lacks what its type needs.
func (e Event) Validate() error {
	invalid := func(msg string) error { return errors.New("observation event: " + msg) }
	switch {
	case e.SessionId == "":
		return invalid("no session id")
	case !slices.Contains(reasons, e.Reason):
		return invalid("unknown reason")
	}
	switch e.Type {
	case Attached, Detached, Terminated:
		if e.UserId == "" || (e.Role != Observer && e.Role != Moderator) {
			return invalid("no user or role")
		}
		if e.Type == Detached && e.Reason == ReasonNone {
			return invalid("no reason")
		}
		if e.Type == Terminated && e.Role != Moderator {
			return invalid("only a moderator terminates")
		}
	case ConnectionRefused:
		if e.Reason == ReasonNone {
			return invalid("no reason")
		}
	default:
		return invalid("unknown type")
	}
	return nil
}
