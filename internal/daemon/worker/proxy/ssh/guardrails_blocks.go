// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"sync"
	"time"

	"github.com/paktek123/hadd/internal/guardrails"
)

// blockRegistry keeps one block counter per session for the life of the worker
// process, so that reconnecting does not reset the limit on blocked commands.
// A counter is dropped only after its session has expired.
type blockRegistry struct {
	mu  sync.Mutex
	m   map[string]blockEntry
	now func() time.Time // nil uses time.Now
}

type blockEntry struct {
	counter *guardrails.BlockCounter
	until   time.Time
}

var sessionBlocks = &blockRegistry{}

// get returns the session's counter, storing fresh if there is none. The
// expiry of the first connection is kept: all connections of a session share
// one expiry.
func (r *blockRegistry) get(sessionId string, fresh *guardrails.BlockCounter, until time.Time) *guardrails.BlockCounter {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now
	if r.now != nil {
		now = r.now
	}
	t := now()
	for id, e := range r.m {
		if t.After(e.until) {
			delete(r.m, id)
		}
	}
	if e, ok := r.m[sessionId]; ok {
		return e.counter
	}
	if r.m == nil {
		r.m = map[string]blockEntry{}
	}
	r.m[sessionId] = blockEntry{counter: fresh, until: until}
	return fresh
}

// withSessionBlockCount shares the block counter between the connections of a
// session until it expires. It does not depend on the order of the options:
// HandleSession applies it after all of them and refuses the session if there
// are no guardrails to apply it to.
func withSessionBlockCount(expiry time.Time) HandleOption {
	return func(o *handleOptions) {
		o.shareBlocks, o.shareBlocksUntil = true, expiry
	}
}

// applyBlockSharing hands the shared expiry to the guardrails. It reports
// false if sharing was requested and cannot be applied.
func (o *handleOptions) applyBlockSharing() bool {
	if !o.shareBlocks {
		return true
	}
	if o.guardrails == nil || o.shareBlocksUntil.IsZero() {
		return false
	}
	o.guardrails.sharedUntil = o.shareBlocksUntil
	return true
}
