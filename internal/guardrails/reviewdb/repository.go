// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package reviewdb keeps the reviews of commands that a require_review
// guardrail rule refused (docs/rfc/guardrails.md). An approval covers one rule,
// target, user and exact command, is used at most once and lapses within an
// hour. Time is the database's, so controllers agree on expiry, and each change
// is one conditional statement.
//
// A review holds only the SHA-256 of the command; CommandStore keeps what the
// approver is shown. Errors are those of
// this package. None wraps a database error, whose detail could hold the hash.
//
// The controller's answer to a worker (internal/guardrails/reviewcheck) and
// the review API use it. It
// writes no audit event and authorizes nobody; the caller must do both.
package reviewdb

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"github.com/paktek123/hadd/internal/db"
)

const (
	// MaxTTL is the longest a review and its approval can last.
	MaxTTL = time.Hour
	// MaxPending bounds the undecided reviews one user can have, so that
	// refused commands cannot flood the approvers. Requests made at the same
	// moment can pass it by a few.
	MaxPending = 10
)

// Errors returned by Repository.
var (
	ErrStore        = errors.New("reviewdb: the review store failed")
	ErrInvalid      = errors.New("reviewdb: invalid review")
	ErrTooMany      = errors.New("reviewdb: too many reviews are waiting for this user")
	ErrNotFound     = errors.New("reviewdb: no such review")
	ErrNotPending   = errors.New("reviewdb: the review has been decided")
	ErrSelfApproval = errors.New("reviewdb: a user cannot decide their own review")
	ErrExpired      = errors.New("reviewdb: the review has expired")
	ErrNotApproved  = errors.New("reviewdb: no approval covers this command")
)

// BindSum is Bind for a caller that holds only the SHA-256 of the command.
func BindSum(ruleID, targetID, requesterID string, sum []byte) (Binding, error) {
	if ruleID == "" || targetID == "" || requesterID == "" || len(sum) != sha256.Size {
		return Binding{}, ErrInvalid
	}
	return Binding{RuleID: ruleID, TargetID: targetID, RequesterID: requesterID, commandHash: hex.EncodeToString(sum)}, nil
}

// Binding is what an approval covers. A difference in any part is another
// review.
type Binding struct {
	RuleID, TargetID, RequesterID string
	// commandHash is set by Bind only.
	commandHash string
}

// Bind binds a review to the exact bytes of a command.
func Bind(ruleID, targetID, requesterID string, command []byte) (Binding, error) {
	if len(command) == 0 {
		return Binding{}, ErrInvalid
	}
	sum := sha256.Sum256(command)
	return BindSum(ruleID, targetID, requesterID, sum[:])
}

func (b Binding) args(more ...any) []any {
	return append([]any{
		sql.Named("rule", b.RuleID), sql.Named("target", b.TargetID),
		sql.Named("requester", b.RequesterID), sql.Named("hash", b.commandHash),
	}, more...)
}

const (
	matches = `rule_id = @rule and target_id = @target and requester_id = @requester and command_hash = @hash`

	expireQuery = `
update guardrail_review set state = 'expired'
 where ` + matches + ` and state in ('pending', 'approved') and expire_time <= now()`

	insertQuery = `
insert into guardrail_review (public_id, rule_id, target_id, requester_id, command_hash, expire_time)
select @id, @rule, @target, @requester, @hash, now() + make_interval(secs => @ttl)
 where (select count(*) from guardrail_review
         where requester_id = @requester and state = 'pending' and expire_time > now()) < @max
on conflict do nothing`

	openQuery = `
select public_id, state from guardrail_review
 where ` + matches + ` and state in ('pending', 'approved') and expire_time > now()`

	decideQuery = `
update guardrail_review set state = @state, approver_id = @approver
 where public_id = @id and state = 'pending' and requester_id <> @approver and expire_time > now()`

	consumeQuery = `
update guardrail_review set state = 'consumed'
 where public_id = @id and ` + matches + ` and state = 'approved' and expire_time > now()
   and (run_even_if_blocked or not @blocked)`

	approveBlockedQuery = `
update guardrail_review set state = 'approved', approver_id = @approver, run_even_if_blocked = true
 where public_id = @id and state = 'pending' and requester_id <> @approver and expire_time > now()
   and rule_id like 'analyzer:%'`

	lookupQuery = `
select requester_id, state, expire_time > now() from guardrail_review where public_id = @id`
)

// Repository stores command reviews.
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

// Open returns the open review of the binding, recording a pending one with the
// id newID, which lapses after ttl, when there is none. approved reports that
// Consume can use it.
func (r *Repository) Open(ctx context.Context, b Binding, newID string, ttl time.Duration) (id string, approved bool, err error) {
	if b.commandHash == "" || newID == "" || ttl <= 0 || ttl > MaxTTL {
		return "", false, ErrInvalid
	}
	// An expired review would otherwise still count as the open one.
	if _, err := r.writer.Exec(ctx, expireQuery, b.args()); err != nil {
		return "", false, ErrStore
	}
	_, err = r.writer.Exec(ctx, insertQuery, b.args(sql.Named("id", newID), sql.Named("ttl", ttl.Seconds()), sql.Named("max", MaxPending)))
	if err != nil {
		return "", false, ErrStore
	}
	id, state, found, err := r.open(ctx, b)
	switch {
	case err != nil:
		return "", false, err
	case !found:
		return "", false, ErrTooMany
	}
	return id, state == "approved", nil
}

func (r *Repository) open(ctx context.Context, b Binding) (id, state string, found bool, err error) {
	rows, err := r.reader.Query(ctx, openQuery, b.args())
	if err != nil {
		return "", "", false, ErrStore
	}
	defer rows.Close()
	if rows.Next() {
		if err := rows.Scan(&id, &state); err != nil {
			return "", "", false, ErrStore
		}
		found = true
	}
	if rows.Err() != nil {
		return "", "", false, ErrStore
	}
	return id, state, found, nil
}

// Decide approves or denies a pending review. The caller must already have
// checked that approverID is allowed to decide it.
func (r *Repository) Decide(ctx context.Context, id, approverID string, approve bool) error {
	if id == "" || approverID == "" {
		return ErrInvalid
	}
	state := "denied"
	if approve {
		state = "approved"
	}
	return r.decide(ctx, id, approverID, decideQuery, sql.Named("state", state))
}

// ApproveEvenIfBlocked approves a pending review of an analyzer rule so that
// the command also runs when it is rated block at the time it is run. The
// caller must already have checked that approverID is allowed to decide it.
func (r *Repository) ApproveEvenIfBlocked(ctx context.Context, id, approverID string) error {
	if id == "" || approverID == "" {
		return ErrInvalid
	}
	return r.decide(ctx, id, approverID, approveBlockedQuery)
}

func (r *Repository) decide(ctx context.Context, id, approverID, query string, more ...any) error {
	n, err := r.writer.Exec(ctx, query, append([]any{sql.Named("id", id), sql.Named("approver", approverID)}, more...))
	if err != nil {
		return ErrStore
	}
	if n == 1 {
		return nil
	}
	rows, err := r.reader.Query(ctx, lookupQuery, []any{sql.Named("id", id)})
	if err != nil {
		return ErrStore
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return ErrStore
		}
		return ErrNotFound
	}
	var requester, current string
	var live bool
	if err := rows.Scan(&requester, &current, &live); err != nil {
		return ErrStore
	}
	switch {
	case requester == approverID:
		return ErrSelfApproval
	case current == "expired" || (current == "pending" && !live):
		return ErrExpired
	case current != "pending":
		return ErrNotPending
	}
	return ErrStore
}

// Consume uses the approval of the binding, once, and returns the id of its
// review. Without a live approval it returns ErrNotApproved.
func (r *Repository) Consume(ctx context.Context, b Binding) (string, error) {
	return r.consume(ctx, b, false)
}

// ConsumeBlocked is Consume for a command rated block: it uses only an approval
// given with ApproveEvenIfBlocked, and leaves any other in place.
func (r *Repository) ConsumeBlocked(ctx context.Context, b Binding) (string, error) {
	return r.consume(ctx, b, true)
}

func (r *Repository) consume(ctx context.Context, b Binding, blocked bool) (string, error) {
	if b.commandHash == "" {
		return "", ErrInvalid
	}
	id, state, found, err := r.open(ctx, b)
	switch {
	case err != nil:
		return "", err
	case !found || state != "approved":
		return "", ErrNotApproved
	}
	n, err := r.writer.Exec(ctx, consumeQuery, b.args(sql.Named("id", id), sql.Named("blocked", blocked)))
	if err != nil {
		return "", ErrStore
	}
	// Another use got there first, or the approval does not cover a blocked
	// command.
	if n != 1 {
		return "", ErrNotApproved
	}
	return id, nil
}
