// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe

import "sync"

// Registry holds one Broadcaster for each session that has a connection on this
// worker. The zero value is ready to use. It is safe for concurrent use.
type Registry struct {
	mu       sync.Mutex
	sessions map[string]*entry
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
