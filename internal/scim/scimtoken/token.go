// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package scimtoken generates and checks the bearer tokens an identity
// provider will use to call SCIM. Only the hash of a token is meant to be
// stored. No SCIM endpoint exists yet.
package scimtoken

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const (
	// Prefix lets secret scanners recognise a leaked token.
	Prefix      = "hscim_"
	randomBytes = 32
)

// ErrUnauthorized is returned for every request that must be refused.
var ErrUnauthorized = errors.New("scimtoken: unauthorized")

// New returns a token to show once and the hash to store.
func New() (token string, hash []byte, err error) {
	b := make([]byte, randomBytes)
	if _, err := rand.Read(b); err != nil {
		return "", nil, fmt.Errorf("scimtoken: could not read random data: %w", err)
	}
	token = Prefix + base64.RawURLEncoding.EncodeToString(b)
	h := sha256.Sum256([]byte(token))
	return token, h[:], nil
}

// CheckHeader verifies the value of an Authorization header against the stored
// hash. An absent or malformed stored hash refuses every request.
func CheckHeader(header string, hash []byte) error {
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") ||
		len(token) != len(Prefix)+base64.RawURLEncoding.EncodedLen(randomBytes) ||
		!strings.HasPrefix(token, Prefix) {
		return ErrUnauthorized
	}
	h := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(h[:], hash) != 1 {
		return ErrUnauthorized
	}
	return nil
}
