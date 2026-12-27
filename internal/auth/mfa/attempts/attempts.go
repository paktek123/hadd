// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package attempts decides when repeated second factor failures lock an
// account. It holds no state itself, so that the caller can persist State and
// have every controller see the same count. Nothing in the product calls it
// yet.
package attempts

import "time"

const (
	// MaxFailures is the number of failures within Window that locks.
	MaxFailures = 5
	// Window is how long a failure counts.
	Window = 15 * time.Minute
	// LockDuration is how long a lock lasts.
	LockDuration = 15 * time.Minute
)

// State is the per-account record. The zero value has no failures.
type State struct {
	Failures    int
	WindowStart time.Time
	LockedUntil time.Time
}

// Allowed reports whether a code may be checked now. A caller must not check
// the code at all when it returns false, so that a locked account learns
// nothing about its guess.
func (s State) Allowed(now time.Time) bool {
	return !now.Before(s.LockedUntil)
}

// Failed returns the state after a wrong code.
func (s State) Failed(now time.Time) State {
	if !s.Allowed(now) {
		return s
	}
	if s.Failures <= 0 || now.Sub(s.WindowStart) >= Window {
		s = State{WindowStart: now}
	}
	s.Failures++
	if s.Failures >= MaxFailures {
		return State{LockedUntil: now.Add(LockDuration)}
	}
	return s
}

// Succeeded returns the state after a correct code. It does not lift a lock.
func (s State) Succeeded(now time.Time) State {
	if !s.Allowed(now) {
		return s
	}
	return State{}
}
