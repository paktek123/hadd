// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package reviewcheck answers whether a command that a require_review
// guardrail rule matched in a session may run (docs/rfc/guardrails.md). The
// caller names the session, the rule and the SHA-256 of the command; the user
// and target are read from the database.
package reviewcheck

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/guardrails/reviewdb"
)

// reviewIdPrefix is the prefix of the ids of reviews.
const reviewIdPrefix = "grrv"

// Errors returned by Check. Neither wraps a database error.
var (
	ErrRefused = errors.New("reviewcheck: refused")
	ErrFailed  = errors.New("reviewcheck: the review could not be checked")
)

// sessionQuery returns who the session belongs to and where it goes, when the
// session is live and has a connection authorized on the worker.
const sessionQuery = `
select s.user_id, s.target_id, s.project_id
  from session s
 where s.public_id = @session_id
   and s.user_id is not null
   and s.target_id is not null
   and s.project_id is not null
   and s.expiration_time > now()
   and exists (select 1 from session_connection c
                where c.session_id = s.public_id and c.worker_id = @worker_id)
   and not exists (select 1 from session_state st
                    where st.session_id = s.public_id and st.state in ('canceling', 'terminated'))`

const (
	forgetRequestsQuery = `delete from guardrail_review_request where expire_time <= now()`

	recordRequestQuery = `
insert into guardrail_review_request (nonce, expire_time)
values (@nonce, now() + make_interval(secs => @keep))
on conflict do nothing`
)

// FirstRequest records the nonce of a request for keep and reports whether no
// controller had recorded it. keep must be longer than a request stays recent.
func FirstRequest(ctx context.Context, w db.Writer, nonce []byte, keep time.Duration) (bool, error) {
	if w == nil || len(nonce) == 0 || keep <= 0 {
		return false, ErrRefused
	}
	if _, err := w.Exec(ctx, forgetRequestsQuery, nil); err != nil {
		return false, ErrFailed
	}
	n, err := w.Exec(ctx, recordRequestQuery, []any{sql.Named("nonce", nonce), sql.Named("keep", keep.Seconds())})
	if err != nil {
		return false, ErrFailed
	}
	return n == 1, nil
}

// Request is one command to check.
type Request struct {
	// SessionId and RuleId come from the worker.
	SessionId, RuleId string
	// WorkerId must come from the authenticated identity of the calling
	// worker, never from a value the worker sent.
	WorkerId string
	// CommandSum is the SHA-256 of the exact command bytes.
	CommandSum []byte
	// ApprovedOnly records no review when no approval covers the command.
	ApprovedOnly bool
	// RatedBlocked uses only an approval that covers a blocked command.
	RatedBlocked bool
}

// Result is the answer. ReviewId is the review whose approval was used when
// Approved is true, and otherwise the one waiting for a decision.
type Result struct {
	Approved              bool
	ReviewId              string
	RequesterId, TargetId string
	// ProjectId is the project of the session.
	ProjectId string
	// Created is true when this check recorded the review.
	Created bool
}

// Check uses up the approval that covers the command and reports Approved. With
// no approval it records a pending review, or finds the one already waiting,
// unless req.ApprovedOnly is set.
// Anything else is an error, and the command must then not run.
func Check(ctx context.Context, r db.Reader, w db.Writer, req Request) (Result, error) {
	if r == nil || w == nil || req.SessionId == "" || req.WorkerId == "" || req.RuleId == "" ||
		(req.RatedBlocked && !req.ApprovedOnly) {
		return Result{}, ErrRefused
	}
	repo, err := reviewdb.New(r, w)
	if err != nil {
		return Result{}, ErrFailed
	}
	res, err := lookupSession(ctx, r, req)
	if err != nil {
		return Result{}, err
	}
	b, err := reviewdb.BindSum(req.RuleId, res.TargetId, res.RequesterId, req.CommandSum)
	if err != nil {
		return Result{}, ErrRefused
	}
	consume := repo.Consume
	if req.RatedBlocked {
		consume = repo.ConsumeBlocked
	}
	id, err := consume(ctx, b)
	switch {
	case err == nil:
		res.Approved, res.ReviewId = true, id
		return res, nil
	case !errors.Is(err, reviewdb.ErrNotApproved):
		return Result{}, ErrFailed
	}
	if req.ApprovedOnly {
		return res, nil
	}
	newId, err := db.NewPublicId(ctx, reviewIdPrefix)
	if err != nil {
		return Result{}, ErrFailed
	}
	// An approval given since the Consume above is left for the next attempt.
	id, _, err = repo.Open(ctx, b, newId, reviewdb.MaxTTL)
	switch {
	case errors.Is(err, reviewdb.ErrTooMany):
		return Result{}, ErrRefused
	case err != nil:
		return Result{}, ErrFailed
	}
	res.ReviewId, res.Created = id, id == newId
	return res, nil
}

func lookupSession(ctx context.Context, r db.Reader, req Request) (Result, error) {
	rows, err := r.Query(ctx, sessionQuery, []any{sql.Named("session_id", req.SessionId), sql.Named("worker_id", req.WorkerId)})
	if err != nil {
		return Result{}, ErrFailed
	}
	defer rows.Close()
	var res Result
	if !rows.Next() {
		if rows.Err() != nil {
			return Result{}, ErrFailed
		}
		return Result{}, ErrRefused
	}
	if err := rows.Scan(&res.RequesterId, &res.TargetId, &res.ProjectId); err != nil {
		return Result{}, ErrFailed
	}
	return res, nil
}
