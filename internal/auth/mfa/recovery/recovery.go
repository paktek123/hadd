// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package recovery generates and checks one-time MFA recovery codes. Only
// hashes are meant to be stored. Nothing in the product calls it yet: password
// authentication does not ask for a second factor.
package recovery

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
)

const (
	// Count is the number of codes in a set.
	Count = 10
	// codeBytes gives each code 80 bits of entropy, enough that a plain
	// SHA-256 of a code cannot be searched.
	codeBytes = 10
	groupSize = 4
)

// ErrInvalidCode is returned when a code matches no unused hash.
var ErrInvalidCode = errors.New("recovery: invalid code")

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// New returns a set of codes to show once to the account owner and the hashes
// to store, in the same order.
func New() (codes []string, hashes [][]byte, err error) {
	for range Count {
		b := make([]byte, codeBytes)
		if _, err := rand.Read(b); err != nil {
			return nil, nil, fmt.Errorf("recovery: could not read random data: %w", err)
		}
		raw := encoding.EncodeToString(b)
		var groups []string
		for i := 0; i < len(raw); i += groupSize {
			groups = append(groups, raw[i:i+groupSize])
		}
		codes = append(codes, strings.Join(groups, "-"))
		h := sha256.Sum256([]byte(raw))
		hashes = append(hashes, h[:])
	}
	return codes, hashes, nil
}

// Match returns the index in hashes of the unused code. Case, spaces and
// dashes in code are ignored. The caller must delete that hash atomically with
// accepting the login so that the code works once.
func Match(code string, hashes [][]byte) (int, error) {
	// A code is 16 characters; anything far longer is not normalised at all.
	if len(code) > 64 {
		return -1, ErrInvalidCode
	}
	raw := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
	if len(raw) != encoding.EncodedLen(codeBytes) {
		return -1, ErrInvalidCode
	}
	h := sha256.Sum256([]byte(raw))
	found := -1
	for i, stored := range hashes {
		if subtle.ConstantTimeCompare(h[:], stored) == 1 {
			found = i
		}
	}
	if found < 0 {
		return -1, ErrInvalidCode
	}
	return found, nil
}
