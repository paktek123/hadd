// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package approvaldb keeps run approvals in the database, with the rules of
// approvalstore.Store. Time is the database's, so controllers agree on expiry.
// Each change is one conditional statement, so an approval is decided and used
// at most once across controllers.
//
// Errors are those of approvalstore, or ErrStore. None wraps a database error,
// whose detail could hold a fingerprint.
//
// It is a library: only package runrequest, which no API uses, stores approvals
// with it, so no run can be requested or approved. It writes no audit event; the
// caller must.
package approvaldb

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/paktek123/hadd/internal/db"
	berrors "github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/runbook/approvalstore"
)

// ErrStore means the database could not be read or written.
var ErrStore = errors.New("approvaldb: the approval store failed")

const (
	insertQuery = `
insert into runbook_approval (public_id, requester_id, fingerprint, expire_time)
values (@id, @requester, @fingerprint, now() + make_interval(secs => @ttl))`

	decideQuery = `
update runbook_approval set state = @state, approver_id = @approver
 where public_id = @id and state = 'pending' and requester_id <> @approver and expire_time > now()`

	consumeQuery = `
update runbook_approval set state = 'consumed'
 where public_id = @id and requester_id = @requester and state = 'approved'
   and fingerprint = @fingerprint and expire_time > now()`

	fingerprintQuery = `
select fingerprint from runbook_approval where public_id = @id`

	lookupQuery = `
select requester_id, state, expire_time > now() from runbook_approval where public_id = @id`
)

// Repository stores run approvals.
type Repository struct {
	reader db.Reader
	writer db.Writer
}

// New returns a Repository. Both arguments are required.
func New(r db.Reader, w db.Writer) (*Repository, error) {
	if r == nil || w == nil {
		return nil, ErrStore
	}
	return &Repository{reader: r, writer: w}, nil
}

// Request records a pending approval that lapses after ttl.
func (r *Repository) Request(ctx context.Context, id, requesterID, fingerprint string, ttl time.Duration) error {
	if id == "" || requesterID == "" || fingerprint == "" || ttl <= 0 || ttl > approvalstore.MaxTTL {
		return approvalstore.ErrInvalid
	}
	_, err := r.writer.Exec(ctx, insertQuery, []any{sql.Named("id", id), sql.Named("requester", requesterID), sql.Named("fingerprint", fingerprint), sql.Named("ttl", ttl.Seconds())})
	switch {
	case err == nil:
		return nil
	case berrors.IsUniqueError(err):
		return approvalstore.ErrExists
	}
	return ErrStore
}

// Decide approves or denies a pending approval. The caller must already have
// checked that approverID is allowed to decide.
func (r *Repository) Decide(ctx context.Context, id, approverID string, approve bool) error {
	if approverID == "" {
		return approvalstore.ErrInvalid
	}
	state := "denied"
	if approve {
		state = "approved"
	}
	n, err := r.writer.Exec(ctx, decideQuery, []any{sql.Named("id", id), sql.Named("approver", approverID), sql.Named("state", state)})
	if err != nil {
		return ErrStore
	}
	if n == 1 {
		return nil
	}
	row, err := r.lookup(ctx, id)
	switch {
	case err != nil:
		return err
	case row.requester == approverID:
		return approvalstore.ErrSelfApproval
	case row.state != "pending":
		return approvalstore.ErrNotPending
	case !row.live:
		return approvalstore.ErrExpired
	}
	return ErrStore
}

// Consume uses an approval for one run. The requester and fingerprint must be
// the approved ones. A mismatch does not use the approval up.
func (r *Repository) Consume(ctx context.Context, id, requesterID, fingerprint string) error {
	n, err := r.writer.Exec(ctx, consumeQuery, []any{sql.Named("id", id), sql.Named("requester", requesterID), sql.Named("fingerprint", fingerprint)})
	if err != nil {
		return ErrStore
	}
	if n == 1 {
		return nil
	}
	row, err := r.lookup(ctx, id)
	switch {
	case err != nil:
		return err
	case row.requester != requesterID:
		return approvalstore.ErrNotFound
	case row.state != "approved":
		return approvalstore.ErrNotUsable
	case !row.live:
		return approvalstore.ErrExpired
	}
	return approvalstore.ErrMismatch
}

// Fingerprint returns the fingerprint the approval id was requested with. It is
// for checking a run against what was approved and is never shown or logged.
func (r *Repository) Fingerprint(ctx context.Context, id string) (string, error) {
	rows, err := r.reader.Query(ctx, fingerprintQuery, []any{sql.Named("id", id)})
	if err != nil {
		return "", ErrStore
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return "", ErrStore
		}
		return "", approvalstore.ErrNotFound
	}
	var fingerprint string
	if err := rows.Scan(&fingerprint); err != nil {
		return "", ErrStore
	}
	return fingerprint, nil
}

// Requester returns who asked for the approval id.
func (r *Repository) Requester(ctx context.Context, id string) (string, error) {
	row, err := r.lookup(ctx, id)
	if err != nil {
		return "", err
	}
	return row.requester, nil
}

type approvalRow struct {
	requester, state string
	live             bool
}

func (r *Repository) lookup(ctx context.Context, id string) (approvalRow, error) {
	rows, err := r.reader.Query(ctx, lookupQuery, []any{sql.Named("id", id)})
	if err != nil {
		return approvalRow{}, ErrStore
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return approvalRow{}, ErrStore
		}
		return approvalRow{}, approvalstore.ErrNotFound
	}
	var row approvalRow
	if err := rows.Scan(&row.requester, &row.state, &row.live); err != nil {
		return approvalRow{}, ErrStore
	}
	return row, nil
}
