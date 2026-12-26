// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package stepup decides whether a second factor was verified recently enough
// for a sensitive action such as connecting to a protected target. Nothing
// calls it yet: no target can require MFA.
package stepup

import (
	"errors"
	"time"
)

// MaxAge is the longest freshness a policy may allow.
const MaxAge = 12 * time.Hour

// ErrRequired means the user must present the second factor again.
var ErrRequired = errors.New("stepup: a fresh second factor is required")

// Check returns nil when verifiedAt, the time the current token's second
// factor was verified, is within maxAge of now. It fails closed: a zero time,
// a time in the future or an out of range maxAge all require a new factor.
func Check(verifiedAt time.Time, maxAge time.Duration, now time.Time) error {
	if maxAge <= 0 || maxAge > MaxAge || verifiedAt.IsZero() || verifiedAt.After(now) || now.Sub(verifiedAt) > maxAge {
		return ErrRequired
	}
	return nil
}
