// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package cancel maps the cancel key the proxy gives a PostgreSQL client to
// the key of the server connection behind it, so that the client never holds
// the server's key and can only cancel queries of its own session. Nothing
// calls it yet.
package cancel

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

// MaxKeys bounds the keys a Registry holds.
const MaxKeys = 100_000

const (
	codeCancel   = 80877102
	maxSecretLen = 256
)

// ErrRefused means a key could not be registered.
var ErrRefused = errors.New("postgres cancel key refused")

// ClientKey is the key given to the client.
type ClientKey struct {
	ProcessID uint32
	SecretKey uint32
}

// ServerKey is the key the server gave the proxy.
type ServerKey struct {
	ProcessID uint32
	SecretKey []byte
}

type entry struct {
	session string
	secret  uint32
	server  ServerKey
}

// Registry holds the keys of open connections. The zero value is ready to use.
type Registry struct {
	mu   sync.Mutex
	keys map[uint32]entry
}

// Register stores server for the session and returns a new random key for the
// client. The returned function removes it and must be called when the
// connection ends.
func (r *Registry) Register(sessionID string, server ServerKey) (ClientKey, func(), error) {
	if sessionID == "" || len(server.SecretKey) == 0 || len(server.SecretKey) > maxSecretLen {
		return ClientKey{}, nil, ErrRefused
	}
	server.SecretKey = append([]byte(nil), server.SecretKey...)
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.keys) >= MaxKeys {
		return ClientKey{}, nil, fmt.Errorf("%w: too many connections", ErrRefused)
	}
	var b [8]byte
	for {
		if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
			return ClientKey{}, nil, fmt.Errorf("%w: no random data", ErrRefused)
		}
		k := ClientKey{ProcessID: binary.BigEndian.Uint32(b[:4]), SecretKey: binary.BigEndian.Uint32(b[4:])}
		if _, ok := r.keys[k.ProcessID]; ok {
			continue
		}
		if r.keys == nil {
			r.keys = map[uint32]entry{}
		}
		r.keys[k.ProcessID] = entry{session: sessionID, secret: k.SecretKey, server: server}
		var once sync.Once
		return k, func() {
			once.Do(func() {
				r.mu.Lock()
				defer r.mu.Unlock()
				delete(r.keys, k.ProcessID)
			})
		}, nil
	}
}

// Request returns the cancel message to send to the server for a cancel
// request with key k made within the session. It reports false for an unknown
// key, a wrong secret or a key of another session; the caller then ignores the
// request.
func (r *Registry) Request(sessionID string, k ClientKey) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.keys[k.ProcessID]
	if !ok || e.session != sessionID || subtle.ConstantTimeEq(int32(e.secret), int32(k.SecretKey)) != 1 {
		return nil, false
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(12+len(e.server.SecretKey)))
	out = binary.BigEndian.AppendUint32(out, codeCancel)
	out = binary.BigEndian.AppendUint32(out, e.server.ProcessID)
	return append(out, e.server.SecretKey...), true
}
