// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe

import (
	"context"
	"errors"
	"sync"
)

// Registry holds one Broadcaster for each session that has a connection on this
// worker. The zero value is ready to use. It is safe for concurrent use.
type Registry struct {
	// Awaits says that a session needs a moderator, who may then attach while
	// it has no connection. Unmoderated is called when the last moderator of
	// such a session leaves. Both are set before the registry is used.
	Awaits      func(sessionId string) bool
	Unmoderated func(sessionId string)

	mu         sync.Mutex
	sessions   map[string]*entry
	moderators map[string]int
	// waiting counts the connections held for a moderator, and arrived is
	// closed when the first moderator of a session attaches.
	waiting map[string]int
	arrived map[string]chan struct{}
}

// maxWaiting bounds the connections of one session held for a moderator.
const maxWaiting = 8

// ErrTooManyWaiting is returned when a session already has as many
// connections waiting for a moderator as it may.
var ErrTooManyWaiting = errors.New("observe: too many connections are waiting for a moderator")

// AwaitModerator returns once a moderator of the session is attached, or with
// the error of ctx.
func (r *Registry) AwaitModerator(ctx context.Context, sessionId string) error {
	r.mu.Lock()
	if r.moderators[sessionId] > 0 {
		r.mu.Unlock()
		return nil
	}
	if r.waiting == nil {
		r.waiting, r.arrived = map[string]int{}, map[string]chan struct{}{}
	}
	if r.waiting[sessionId] >= maxWaiting {
		r.mu.Unlock()
		return ErrTooManyWaiting
	}
	r.waiting[sessionId]++
	arrived := r.arrived[sessionId]
	if arrived == nil {
		arrived = make(chan struct{})
		r.arrived[sessionId] = arrived
	}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.waiting[sessionId]--
		if r.waiting[sessionId] == 0 {
			delete(r.waiting, sessionId)
			delete(r.arrived, sessionId)
		}
	}()
	select {
	case <-arrived:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Moderate counts one attached moderator of a session that needs one. The
// caller must call release when the moderator leaves.
func (r *Registry) Moderate(sessionId string) (release func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.moderators == nil {
		r.moderators = map[string]int{}
	}
	r.moderators[sessionId]++
	if arrived := r.arrived[sessionId]; arrived != nil {
		close(arrived)
		delete(r.arrived, sessionId)
	}
	return sync.OnceFunc(func() {
		r.mu.Lock()
		r.moderators[sessionId]--
		last := r.moderators[sessionId] == 0
		if last {
			delete(r.moderators, sessionId)
		}
		r.mu.Unlock()
		if last && r.Unmoderated != nil {
			r.Unmoderated(sessionId)
		}
	})
}

// Moderated says whether a moderator of the session is attached.
func (r *Registry) Moderated(sessionId string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.moderators[sessionId] > 0
}

// Observable says whether an observer may try to attach to the session: it has
// a connection, or it waits for a moderator.
func (r *Registry) Observable(sessionId string) bool {
	if _, ok := r.Lookup(sessionId); ok {
		return true
	}
	return r.Awaits != nil && r.Awaits(sessionId)
}

type entry struct {
	b     *Broadcaster
	conns int
}

// Join returns the broadcaster of a session for one connection. The caller must
// call release when the connection ends. The broadcaster is closed when the
// last connection of the session has released it.
func (r *Registry) Join(sessionId string) (b *Broadcaster, release func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.sessions[sessionId]
	if e == nil {
		e = &entry{b: New()}
		if r.sessions == nil {
			r.sessions = map[string]*entry{}
		}
		r.sessions[sessionId] = e
	}
	e.conns++
	return e.b, sync.OnceFunc(func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		e.conns--
		if e.conns == 0 {
			delete(r.sessions, sessionId)
			_ = e.b.Close()
		}
	})
}

// Lookup returns the broadcaster of a session that has a connection.
func (r *Registry) Lookup(sessionId string) (*Broadcaster, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.sessions[sessionId]; e != nil {
		return e.b, true
	}
	return nil, false
}
