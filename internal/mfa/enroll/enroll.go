// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package enroll creates a new TOTP factor: the shared secret and the
// otpauth URI an authenticator app reads. It is not wired into any API.
package enroll

import (
	"crypto/rand"
	"encoding/base32"
	"errors"
	"io"
	"net/url"
	"strings"
	"unicode"
)

// SecretBytes is the size of a generated secret, the size of a SHA1 block
// output as RFC 4226 recommends.
const SecretBytes = 20

const maxLabelLen = 255

var (
	// ErrInvalidLabel is returned for an issuer or account name that is empty,
	// too long, or holds a colon or control character.
	ErrInvalidLabel = errors.New("totp enrolment: invalid issuer or account name")
	// ErrInvalidSecret is returned for a secret that is too short.
	ErrInvalidSecret = errors.New("totp enrolment: invalid secret")
)

// NewSecret returns a random shared secret.
func NewSecret() ([]byte, error) { return newSecret(rand.Reader) }

func newSecret(r io.Reader) ([]byte, error) {
	b := make([]byte, SecretBytes)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, errors.New("totp enrolment: unable to read random bytes")
	}
	return b, nil
}

// validLabel refuses a colon, which separates issuer from account in the URI,
// and characters that would change what a person sees in their app.
func validLabel(s string) bool {
	return s != "" && len(s) <= maxLabelLen && strings.IndexFunc(s, func(r rune) bool {
		return r == ':' || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	}) < 0
}

// URI returns the otpauth URI of the secret. The result contains the secret:
// show it to the enrolling user only, and never log or store it.
func URI(secret []byte, issuer, account string) (string, error) {
	if len(secret) < 16 {
		return "", ErrInvalidSecret
	}
	if !validLabel(issuer) || !validLabel(account) {
		return "", ErrInvalidLabel
	}
	q := url.Values{}
	q.Set("secret", base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	u := url.URL{
		Scheme: "otpauth",
		Host:   "totp",
		Path:   "/" + issuer + ":" + account,
		// Some apps show a "+" literally, so spaces are written as %20.
		RawQuery: strings.ReplaceAll(q.Encode(), "+", "%20"),
	}
	return u.String(), nil
}
