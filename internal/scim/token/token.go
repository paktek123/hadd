// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package token makes and checks the bearer tokens a SCIM client presents.
// Only a digest is meant to be stored. It is not wired into an endpoint.
package token

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"strings"
)

const (
	// Prefix marks the token type, so that secret scanners can recognise it.
	Prefix    = "hscim_"
	rawBytes  = 32
	encodedLn = 43 // unpadded base64url of rawBytes
)

// ErrUnauthorized is returned for a missing, malformed or wrong token. The
// cases are not told apart.
var ErrUnauthorized = errors.New("scim: unauthorized")

// Digest is what is stored for a token.
type Digest [sha256.Size]byte

// New returns a token, to be shown once, and the digest to store.
func New() (string, Digest, error) { return newToken(rand.Reader) }

func newToken(r io.Reader) (string, Digest, error) {
	b := make([]byte, rawBytes)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", Digest{}, errors.New("scim: unable to read random bytes")
	}
	t := Prefix + base64.RawURLEncoding.EncodeToString(b)
	return t, sha256.Sum256([]byte(t)), nil
}

// Authenticate checks the value of an Authorization header against the stored
// digests and returns the index of the one that matches.
func Authenticate(header string, stored []Digest) (int, error) {
	scheme, t, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || len(t) != len(Prefix)+encodedLn || !strings.HasPrefix(t, Prefix) {
		return -1, ErrUnauthorized
	}
	got := sha256.Sum256([]byte(t))
	found := -1
	for i := range stored {
		if subtle.ConstantTimeCompare(stored[i][:], got[:]) == 1 {
			found = i
		}
	}
	if found < 0 {
		return -1, ErrUnauthorized
	}
	return found, nil
}
