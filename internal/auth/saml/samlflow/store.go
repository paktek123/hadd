// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package samlflow keeps outstanding SAML requests and used assertions in the
// database, so that every controller sees them. No login flow calls it: SAML
// login is not available.
package samlflow

import (
	"context"
	"crypto/sha256"
	stderrors "errors"
	"time"

	"github.com/paktek123/hadd/internal/auth/saml/conditions"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
)

const (
	// MaxRequestLifetime is how long a user may take at the IdP.
	MaxRequestLifetime = 10 * time.Minute
	maxIdLength        = 256
	// minBrowserSecret keeps the browser binding from being guessed.
	minBrowserSecret = 32
)

// ErrRefused is returned for a response that must not be accepted.
var ErrRefused = stderrors.New("samlflow: refused")

// Store keeps login state.
type Store struct {
	writer db.Writer
	clock  func() time.Time
}

// NewStore returns a Store.
func NewStore(ctx context.Context, w db.Writer) (*Store, error) {
	if w == nil {
		return nil, errors.New(ctx, errors.InvalidParameter, "samlflow.NewStore", "missing db writer")
	}
	return &Store{writer: w, clock: time.Now}, nil
}

// StartRequest records a request the controller is about to send. The browser
// secret is a random value of at least 32 bytes set in the browser that
// started the login; only its digest is stored.
func (s *Store) StartRequest(ctx context.Context, authMethodId, requestId, browserSecret string) error {
	const op = "samlflow.(Store).StartRequest"
	if authMethodId == "" || requestId == "" || len(requestId) > maxIdLength || len(browserSecret) < minBrowserSecret {
		return errors.New(ctx, errors.InvalidParameter, op, "auth method, request id and browser secret are required")
	}
	h := sha256.Sum256([]byte(browserSecret))
	if _, err := s.writer.Exec(ctx, `insert into auth_saml_request (auth_method_id, request_id, browser_hash, expiration_time) values (?, ?, ?, ?)`,
		[]any{authMethodId, requestId, h[:], s.clock().Add(MaxRequestLifetime)}); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	return nil
}

// ConsumeRequest accepts the answer to an outstanding request once, and only
// from the browser that started it. A wrong browser secret does not use up the
// request, so that knowing a request id is not enough to cancel a login.
func (s *Store) ConsumeRequest(ctx context.Context, authMethodId, requestId, browserSecret string) error {
	const op = "samlflow.(Store).ConsumeRequest"
	h := sha256.Sum256([]byte(browserSecret))
	n, err := s.writer.Exec(ctx, `delete from auth_saml_request where auth_method_id = ? and request_id = ? and browser_hash = ? and expiration_time > ?`,
		[]any{authMethodId, requestId, h[:], s.clock()})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	if n != 1 {
		return ErrRefused
	}
	return nil
}

// UseAssertion records a verified assertion. It returns ErrRefused if the
// assertion was recorded before or has expired. The record outlives the
// assertion by the tolerated clock skew.
func (s *Store) UseAssertion(ctx context.Context, authMethodId, assertionId string, notOnOrAfter time.Time) error {
	const op = "samlflow.(Store).UseAssertion"
	until := notOnOrAfter.Add(conditions.Skew)
	if authMethodId == "" || assertionId == "" || len(assertionId) > maxIdLength || !until.After(s.clock()) {
		return ErrRefused
	}
	h := sha256.Sum256([]byte(assertionId))
	n, err := s.writer.Exec(ctx, `insert into auth_saml_used_assertion (auth_method_id, assertion_hash, expiration_time) values (?, ?, ?)
on conflict (auth_method_id, assertion_hash) do nothing`, []any{authMethodId, h[:], until})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	if n != 1 {
		return ErrRefused
	}
	return nil
}

// Purge deletes expired requests and assertion records.
func (s *Store) Purge(ctx context.Context) error {
	const op = "samlflow.(Store).Purge"
	now := s.clock()
	for _, q := range []string{
		`delete from auth_saml_request where expiration_time <= ?`,
		`delete from auth_saml_used_assertion where expiration_time <= ?`,
	} {
		if _, err := s.writer.Exec(ctx, q, []any{now}); err != nil {
			return errors.Wrap(ctx, err, op)
		}
	}
	return nil
}
