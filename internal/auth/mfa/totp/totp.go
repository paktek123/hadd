// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package totp generates and verifies time-based one-time passwords (RFC 6238,
// HMAC-SHA1, 6 digits, 30 second steps). Nothing in the product calls it yet:
// password authentication does not ask for a second factor.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// Digits is the length of a code.
	Digits = 6
	// Period is the lifetime of one time step.
	Period = 30 * time.Second
	// SecretLength is the length in bytes of a generated secret.
	SecretLength = 20
	// minSecretLength is the RFC 4226 minimum shared secret length.
	minSecretLength = 16
	// skew is the number of steps accepted on each side of the current one.
	skew = 1
)

var (
	// ErrInvalidCode is returned for a code that is malformed, wrong, outside
	// the window or already used. The reasons are deliberately not told apart.
	ErrInvalidCode = errors.New("totp: invalid code")
	// ErrInvalidSecret is returned for a missing or short secret.
	ErrInvalidSecret = errors.New("totp: invalid secret")
)

// NewSecret returns a random secret.
func NewSecret() ([]byte, error) {
	b := make([]byte, SecretLength)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("totp: could not read random data: %w", err)
	}
	return b, nil
}

// Code returns the code for secret at time at.
func Code(secret []byte, at time.Time) (string, error) {
	if len(secret) < minSecretLength {
		return "", ErrInvalidSecret
	}
	if at.Unix() < 0 {
		return "", ErrInvalidCode
	}
	return hotp(secret, step(at)), nil
}

// Verify checks code against secret at time now, accepting one step of clock
// skew either way. lastStep is the step returned by the previous successful
// verification (zero if there was none): a code for that step or an earlier
// one is refused, so a code cannot be replayed. The caller must store the
// returned step atomically with accepting the login.
func Verify(secret []byte, code string, now time.Time, lastStep uint64) (uint64, error) {
	if len(secret) < minSecretLength {
		return 0, ErrInvalidSecret
	}
	if len(code) != Digits || now.Unix() < 0 {
		return 0, ErrInvalidCode
	}
	cur := step(now)
	var matched uint64
	found := false
	// Every step in the window is computed so that timing does not tell which
	// one matched.
	for d := -skew; d <= skew; d++ {
		if d < 0 && cur < uint64(-d) {
			continue
		}
		s := cur + uint64(d)
		if subtle.ConstantTimeCompare([]byte(hotp(secret, s)), []byte(code)) == 1 && s > lastStep {
			matched, found = s, true
		}
	}
	if !found {
		return 0, ErrInvalidCode
	}
	return matched, nil
}

// ProvisioningURI returns the otpauth URI that authenticator applications read
// from a QR code. The result contains the secret: show it once to the account
// owner and never log or store it.
func ProvisioningURI(secret []byte, issuer, account string) (string, error) {
	if len(secret) < minSecretLength {
		return "", ErrInvalidSecret
	}
	if issuer == "" || account == "" || strings.Contains(issuer, ":") || strings.Contains(account, ":") {
		return "", errors.New("totp: issuer and account are required and must not contain a colon")
	}
	q := url.Values{}
	q.Set("secret", base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(Digits))
	q.Set("period", fmt.Sprint(int(Period/time.Second)))
	u := url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + issuer + ":" + account, RawQuery: strings.ReplaceAll(q.Encode(), "+", "%20")}
	return u.String(), nil
}

func step(at time.Time) uint64 { return uint64(at.Unix()) / uint64(Period/time.Second) }

func hotp(secret []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", Digits, v%1_000_000)
}
