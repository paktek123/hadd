// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package totp implements time-based one-time passwords (RFC 6238) with the
// parameters authenticator apps agree on: HMAC-SHA1, six digits and a 30
// second step. It is not wired into any authentication flow.
package totp

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const (
	// Digits is the length of a code.
	Digits = 6
	// Period is how long one code is current.
	Period = 30 * time.Second
	// MinSecretBytes is the shortest shared secret accepted (RFC 4226).
	MinSecretBytes = 16

	// skewSteps is how many steps of clock difference are tolerated on each
	// side of the current one.
	skewSteps = 1
	modulus   = 1_000_000
)

var (
	// ErrSecretTooShort is returned for a secret under MinSecretBytes.
	ErrSecretTooShort = errors.New("totp: secret is too short")
	// ErrInvalidCode is returned for a code that does not match, is
	// malformed, or has already been used. The cases are not told apart.
	ErrInvalidCode = errors.New("totp: invalid code")
	// ErrInvalidTime is returned for a time before the Unix epoch.
	ErrInvalidTime = errors.New("totp: invalid time")
)

// hotp returns the RFC 4226 code of a counter.
func hotp(secret []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", Digits, v%modulus)
}

func counterAt(t time.Time) (int64, error) {
	if t.Unix() < 0 {
		return 0, ErrInvalidTime
	}
	return t.Unix() / int64(Period/time.Second), nil
}

// Code returns the code that is current at t.
func Code(secret []byte, t time.Time) (string, error) {
	if len(secret) < MinSecretBytes {
		return "", ErrSecretTooShort
	}
	c, err := counterAt(t)
	if err != nil {
		return "", err
	}
	return hotp(secret, uint64(c)), nil
}

// Verify checks a code at time t, allowing one step of clock difference either
// way. lastStep is the step returned by the previous successful verification of
// this secret, or zero for the first; a code of that step or an earlier one is
// refused, so a code can be used only once (RFC 6238 section 5.2). On success
// it returns the step to store, which the caller must persist atomically before
// treating the user as verified.
func Verify(secret []byte, code string, t time.Time, lastStep int64) (int64, error) {
	if len(secret) < MinSecretBytes {
		return 0, ErrSecretTooShort
	}
	now, err := counterAt(t)
	if err != nil {
		return 0, err
	}
	if len(code) != Digits {
		return 0, ErrInvalidCode
	}
	matched := int64(-1)
	// Every candidate is computed and compared so that timing does not show
	// which step matched.
	for step := now - skewSteps; step <= now+skewSteps; step++ {
		if step < 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(hotp(secret, uint64(step))), []byte(code)) == 1 && step > lastStep {
			matched = step
		}
	}
	if matched < 0 {
		return 0, ErrInvalidCode
	}
	return matched, nil
}
