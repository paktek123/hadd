// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package runaccess holds the access rules of a requested runbook run
// (docs/rfc/runbooks.md): only the requester and the users who may decide the
// run can see its parameter values, each once, and no one decides their own
// run.
//
// It is a library: no API uses it, so no run can be requested, seen or decided.
// It does not show the commit, the defaults or the target of a run, which an
// approver must also see; the API that uses it has to.
//
// Errors are those of this package. None carries a value or a database error.
package runaccess

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/runbook/approvalstore"
	"github.com/paktek123/hadd/internal/util"
)

// Errors returned by Service.
var (
	// ErrForbidden also covers a run that does not exist, so that existence
	// does not leak.
	ErrForbidden  = errors.New("runaccess: not permitted")
	ErrRevealed   = errors.New("runaccess: the values have already been shown to this user")
	ErrNotSeen    = errors.New("runaccess: the values have to be seen before the run is approved")
	ErrNotPending = errors.New("runaccess: the run cannot be decided any more")
	ErrAudit      = errors.New("runaccess: the audit event could not be written; nothing was done")
	ErrStore      = errors.New("runaccess: the run store failed")
)

// Operations of an Event.
const (
	OpReveal  = "reveal"
	OpApprove = "approve"
	OpDeny    = "deny"
)

// Event is the audit record of a reveal or a decision: ids and parameter names,
// never values.
type Event struct {
	Op, ApprovalID, UserID, ProjectID string
	ParamNames                        []string
}

// Emitter writes audit events.
type Emitter interface {
	Emit(ctx context.Context, e Event) error
}

// Approvals is the approval store (approvaldb.Repository).
type Approvals interface {
	Requester(ctx context.Context, id string) (string, error)
	Decide(ctx context.Context, id, approverID string, approve bool) error
}

// Parameters is the parameter store (paramstore.Repository). Get returns the
// values only of a run that is pending or approved and has not lapsed.
type Parameters interface {
	Get(ctx context.Context, approvalID string) (map[string]string, string, error)
}

// Authorizer reports whether a user may decide the runs of a project.
type Authorizer interface {
	CanDecide(ctx context.Context, userID, projectID, approvalID string) bool
}

const (
	revealQuery = `
insert into runbook_run_parameter_reveal (approval_id, user_id)
values (@approval, @user)
on conflict do nothing`

	seenQuery = `
select 1 from runbook_run_parameter_reveal where approval_id = @approval and user_id = @user`
)

// Service applies the access rules.
type Service struct {
	reader    db.Reader
	writer    db.Writer
	approvals Approvals
	params    Parameters
	auth      Authorizer
	emit      Emitter
}

// New returns a Service. All arguments are required.
func New(r db.Reader, w db.Writer, approvals Approvals, params Parameters, auth Authorizer, emit Emitter) (*Service, error) {
	for _, v := range []any{r, w, approvals, params, auth, emit} {
		if util.IsNil(v) {
			return nil, ErrStore
		}
	}
	return &Service{reader: r, writer: w, approvals: approvals, params: params, auth: auth, emit: emit}, nil
}

// run is one run as the user is allowed to see it.
type run struct {
	requester, project string
	params             map[string]string
}

// load returns the run, or ErrForbidden when the user is neither its requester
// nor allowed to decide it.
func (s *Service) load(ctx context.Context, userID, approvalID string) (run, error) {
	if userID == "" || approvalID == "" {
		return run{}, ErrForbidden
	}
	requester, err := s.approvals.Requester(ctx, approvalID)
	switch {
	case errors.Is(err, approvalstore.ErrNotFound):
		return run{}, ErrForbidden
	case err != nil:
		return run{}, ErrStore
	}
	// A run without stored values, decided or lapsed reads the same as one that
	// does not exist.
	params, project, err := s.params.Get(ctx, approvalID)
	if err != nil || requester == "" || project == "" {
		return run{}, ErrForbidden
	}
	if userID != requester && !s.auth.CanDecide(ctx, userID, project, approvalID) {
		return run{}, ErrForbidden
	}
	return run{requester: requester, project: project, params: params}, nil
}

func (s *Service) audit(ctx context.Context, op, userID, approvalID string, r run) error {
	names := make([]string, 0, len(r.params))
	for n := range r.params {
		names = append(names, n)
	}
	slices.Sort(names)
	if err := s.emit.Emit(ctx, Event{Op: op, ApprovalID: approvalID, UserID: userID, ProjectID: r.project, ParamNames: names}); err != nil {
		return ErrAudit
	}
	return nil
}

// Permitted returns nil when userID asked for the run or may decide it, and it
// is still waiting to run.
func (s *Service) Permitted(ctx context.Context, userID, approvalID string) error {
	_, err := s.load(ctx, userID, approvalID)
	return err
}

// Reveal returns the parameter values of a run, once for each user. The reveal
// is audited before it is recorded, and nothing is returned unless both
// succeed. An audit event can therefore name a reveal that did not happen.
func (s *Service) Reveal(ctx context.Context, userID, approvalID string) (map[string]string, error) {
	r, err := s.load(ctx, userID, approvalID)
	if err != nil {
		return nil, err
	}
	if err := s.audit(ctx, OpReveal, userID, approvalID, r); err != nil {
		return nil, err
	}
	n, err := s.writer.Exec(ctx, revealQuery, []any{sql.Named("approval", approvalID), sql.Named("user", userID)})
	switch {
	case err != nil:
		return nil, ErrStore
	case n != 1:
		return nil, ErrRevealed
	}
	return r.params, nil
}

// Decide approves or denies a pending run. The user must be allowed to decide
// it, must not be its requester and, to approve it, must have been shown its
// values. The decision is audited before it is made.
func (s *Service) Decide(ctx context.Context, userID, approvalID string, approve bool) error {
	r, err := s.load(ctx, userID, approvalID)
	if err != nil {
		return err
	}
	if userID == r.requester || !s.auth.CanDecide(ctx, userID, r.project, approvalID) {
		return ErrForbidden
	}
	op := OpDeny
	if approve {
		op = OpApprove
		seen, err := s.seen(ctx, userID, approvalID)
		switch {
		case err != nil:
			return err
		case !seen:
			return ErrNotSeen
		}
	}
	if err := s.audit(ctx, op, userID, approvalID, r); err != nil {
		return err
	}
	err = s.approvals.Decide(ctx, approvalID, userID, approve)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, approvalstore.ErrNotPending), errors.Is(err, approvalstore.ErrExpired):
		return ErrNotPending
	}
	return ErrStore
}

func (s *Service) seen(ctx context.Context, userID, approvalID string) (bool, error) {
	rows, err := s.reader.Query(ctx, seenQuery, []any{sql.Named("approval", approvalID), sql.Named("user", userID)})
	if err != nil {
		return false, ErrStore
	}
	defer rows.Close()
	found := rows.Next()
	if rows.Err() != nil {
		return false, ErrStore
	}
	return found, nil
}
