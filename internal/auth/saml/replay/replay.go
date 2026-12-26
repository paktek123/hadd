// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package replay remembers which SAML assertions were already accepted so that
// one cannot be used twice. The memory is per process: a deployment with more
// than one controller needs a shared store before SAML can be enabled. No SAML
// auth method exists yet.
package replay

import (
	"errors"
	"sync"
	"time"
)

const (
	maxIdLength  = 256
	defaultLimit = 100_000
)

// ErrReplayed is returned when an assertion must not be accepted.
var ErrReplayed = errors.New("saml: assertion cannot be accepted")

// Cache is safe for concurrent use. The zero value is ready to use.
type Cache struct {
	mu    sync.Mutex
	seen  map[string]time.Time
	limit int // for tests; zero means defaultLimit
}

// Use records the assertion id of an issuer until expires, which must be at
// least the assertion's NotOnOrAfter plus the tolerated clock skew. It fails
// closed: an id already recorded, an invalid argument or a full cache all
// return ErrReplayed.
func (c *Cache) Use(issuer, id string, expires, now time.Time) error {
	if issuer == "" || id == "" || len(id) > maxIdLength || len(issuer) > 4*maxIdLength || !expires.After(now) {
		return ErrReplayed
	}
	key := issuer + "\x00" + id
	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, ok := c.seen[key]; ok && exp.After(now) {
		return ErrReplayed
	}
	limit := c.limit
	if limit == 0 {
		limit = defaultLimit
	}
	if len(c.seen) >= limit {
		for k, exp := range c.seen {
			if !exp.After(now) {
				delete(c.seen, k)
			}
		}
		if len(c.seen) >= limit {
			return ErrReplayed
		}
	}
	if c.seen == nil {
		c.seen = map[string]time.Time{}
	}
	c.seen[key] = expires
	return nil
}
