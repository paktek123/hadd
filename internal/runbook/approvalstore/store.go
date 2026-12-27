// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package approvalstore keeps the state of run approvals: pending, approved or
// denied, then consumed once. A run needs an approval by default
// (docs/rfc/runbooks.md). Every refusal fails closed.
//
// The fingerprint is the canonical encoding of an approval.Binding. It may hold
// a hash of parameter values, so it is never put in an error.
//
// It is a library held in memory: nothing outside tests imports it, so no run
// can be requested or approved.
package approvalstore

import (
	"crypto/subtle"
	"errors"
	"sync"
	"time"
)

// MaxTTL is the longest an approval can live. It matches the ceiling on
// access requests.
const MaxTTL = 7 * 24 * time.Hour

// Errors. They carry no fingerprint.
var (
	ErrInvalid      = errors.New("approvalstore: invalid approval request")
	ErrExists       = errors.New("approvalstore: approval id already exists")
	ErrNotFound     = errors.New("approvalstore: approval not found")
	ErrSelfApproval = errors.New("approvalstore: the requester cannot decide their own run")
	ErrNotPending   = errors.New("approvalstore: approval was already decided")
	ErrNotUsable    = errors.New("approvalstore: run is not approved")
	ErrExpired      = errors.New("approvalstore: approval has expired")
	ErrMismatch     = errors.New("approvalstore: run differs from what was approved")
)

type state int

const (
	pending state = iota
	approved
	denied
	consumed
)

type record struct {
	requesterID, fingerprint string
	expiresAt                time.Time
	state                    state
}

// Store is safe for concurrent use.
type Store struct {
	now func() time.Time

	mu      sync.Mutex
	records map[string]record
}

// New returns an empty Store. A nil now uses time.Now.
func New(now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{now: now, records: map[string]record{}}
}

// Request records a pending approval that lapses after ttl, which covers both
// the wait for a decision and the use of it.
func (s *Store) Request(id, requesterID, fingerprint string, ttl time.Duration) error {
	if id == "" || requesterID == "" || fingerprint == "" || ttl <= 0 || ttl > MaxTTL {
		return ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.records[id]; ok {
		return ErrExists
	}
	s.records[id] = record{requesterID: requesterID, fingerprint: fingerprint, expiresAt: s.now().Add(ttl)}
	return nil
}

// Decide approves or denies a pending approval. The caller must already have
// checked that approverID is allowed to decide.
func (s *Store) Decide(id, approverID string, approve bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[id]
	switch {
	case !ok:
		return ErrNotFound
	case approverID == "":
		return ErrInvalid
	case approverID == r.requesterID:
		return ErrSelfApproval
	case r.state != pending:
		return ErrNotPending
	case !s.now().Before(r.expiresAt):
		return ErrExpired
	}
	r.state = denied
	if approve {
		r.state = approved
	}
	s.records[id] = r
	return nil
}

// Consume uses an approval for one run. The requester and fingerprint must be
// the approved ones. Only one call can succeed; a mismatch does not use the
// approval up.
func (s *Store) Consume(id, requesterID, fingerprint string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[id]
	switch {
	case !ok || r.requesterID != requesterID:
		return ErrNotFound
	case r.state != approved:
		return ErrNotUsable
	case !s.now().Before(r.expiresAt):
		return ErrExpired
	case subtle.ConstantTimeCompare([]byte(r.fingerprint), []byte(fingerprint)) != 1:
		return ErrMismatch
	}
	r.state = consumed
	s.records[id] = r
	return nil
}
