// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package recovery makes one-time recovery codes for a lost second factor. Only
// digests are meant to be stored. It is not wired into any API.
package recovery

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"io"
	"strings"
)

const (
	// Count is how many codes one set holds.
	Count = 10
	// codeBytes gives each code 80 bits, which is why an unsalted fast hash is
	// enough: the codes can not be guessed from their digests.
	codeBytes = 10
)

// ErrInvalidCode is returned for a code that is not in the set.
var ErrInvalidCode = errors.New("recovery: invalid code")

// Digest is what is stored for one code.
type Digest [sha256.Size]byte

// Generate returns a new set: the codes, to be shown to the user once, and the
// digests to store in their place.
func Generate() ([]string, []Digest, error) { return generate(rand.Reader) }

func generate(r io.Reader) ([]string, []Digest, error) {
	codes := make([]string, 0, Count)
	digests := make([]Digest, 0, Count)
	for range Count {
		b := make([]byte, codeBytes)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, nil, errors.New("recovery: unable to read random bytes")
		}
		s := base32.StdEncoding.EncodeToString(b)
		code := s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16]
		codes = append(codes, code)
		digests = append(digests, digest(code))
	}
	return codes, digests, nil
}

// digest ignores case, dashes and spaces, which people change when typing.
func digest(code string) Digest {
	norm := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
	return sha256.Sum256([]byte(norm))
}

// Consume looks the code up and returns the set without it. The caller must
// replace the stored set atomically, so that a code works only once.
func Consume(stored []Digest, code string) ([]Digest, error) {
	want := digest(code)
	found := -1
	for i := range stored {
		if subtle.ConstantTimeCompare(stored[i][:], want[:]) == 1 {
			found = i
		}
	}
	if found < 0 {
		return nil, ErrInvalidCode
	}
	rest := make([]Digest, 0, len(stored)-1)
	rest = append(rest, stored[:found]...)
	return append(rest, stored[found+1:]...), nil
}
