// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package reviewaccess holds the access rules of guardrail command reviews
// (docs/rfc/guardrails.md, security decision 7): each operation needs its own
// guardrail-review action, a command is readable only by users who may approve
// it, no one decides their own review, and a review is approved only when the
// whole command can be shown.
//
// Errors are those of this package. None carries a command or a database error.
package reviewaccess

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/paktek123/hadd/internal/aianalyzer"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/guardrails/reviewdb"
	"github.com/paktek123/hadd/internal/types/action"
	"github.com/paktek123/hadd/internal/util"
)

// Errors returned by Service.
var (
	// ErrForbidden also covers a review that does not exist or is no longer
	// pending, so that existence does not leak.
	ErrForbidden = errors.New("reviewaccess: not permitted")
	ErrNoCommand = errors.New("reviewaccess: the command cannot be shown, so the review cannot be approved")
	ErrMasked    = errors.New("reviewaccess: part of the command is masked, so the review cannot be approved")
	ErrAudit     = errors.New("reviewaccess: the audit event could not be written; nothing was done")
	ErrStore     = errors.New("reviewaccess: the review store failed")
	// ErrNotAnalyzer refuses to approve a blocked command on a review that is
	// not of an analyzer rule.
	ErrNotAnalyzer = errors.New("reviewaccess: only a review of an analyzer rule can cover a blocked command")
)

// Operations of an Event.
const (
	OpView    = "view"
	OpApprove = "approve"
	OpDeny    = "deny"
)

// MaxList bounds the reviews List returns.
const MaxList = 100

// Review is a pending review without its command.
type Review struct {
	ID, RuleID, TargetID, ProjectID, RequesterID string
	ExpireTime                                   time.Time
}

// Event is the audit record of a view or a decision: ids only.
type Event struct {
	Op, ReviewID, UserID, ProjectID, TargetID, RuleID string
	// RunEvenIfBlocked says an approval also covers the command if the
	// analyzer rates it block.
	RunEvenIfBlocked bool
}

// Emitter writes audit events.
type Emitter interface {
	Emit(ctx context.Context, e Event) error
}

// Reviews is the review store (reviewdb.Repository).
type Reviews interface {
	Decide(ctx context.Context, id, approverID string, approve bool) error
	ApproveEvenIfBlocked(ctx context.Context, id, approverID string) error
}

// Commands is the command store (reviewdb.CommandStore).
type Commands interface {
	Get(ctx context.Context, reviewID string) (reviewdb.CommandView, error)
}

// Authorizer reports whether a user holds a guardrail-review action on a review
// of a project, or, with reviewID empty, on the project's reviews.
type Authorizer interface {
	Allowed(ctx context.Context, userID, projectID, reviewID string, a action.Type) bool
}

const (
	selectReviews = `
select r.public_id, r.rule_id, r.target_id, t.project_id, r.requester_id, r.expire_time
  from guardrail_review r
  join target_all_subtypes t on t.public_id = r.target_id
 where r.state = 'pending' and r.expire_time > now()`

	oneQuery  = selectReviews + ` and r.public_id = @id`
	listQuery = selectReviews + ` and t.project_id = @project
 order by r.create_time, r.public_id
 limit @max`
)

// Service applies the access rules.
type Service struct {
	reader   db.Reader
	reviews  Reviews
	commands Commands
	auth     Authorizer
	emit     Emitter
}

// New returns a Service. All arguments are required.
func New(r db.Reader, reviews Reviews, commands Commands, auth Authorizer, emit Emitter) (*Service, error) {
	for _, v := range []any{r, reviews, commands, auth, emit} {
		if util.IsNil(v) {
			return nil, ErrStore
		}
	}
	return &Service{reader: r, reviews: reviews, commands: commands, auth: auth, emit: emit}, nil
}

func (s *Service) query(ctx context.Context, query string, args ...any) ([]Review, error) {
	rows, err := s.reader.Query(ctx, query, args)
	if err != nil {
		return nil, ErrStore
	}
	defer rows.Close()
	var out []Review
	for rows.Next() {
		var r Review
		if err := rows.Scan(&r.ID, &r.RuleID, &r.TargetID, &r.ProjectID, &r.RequesterID, &r.ExpireTime); err != nil {
			return nil, ErrStore
		}
		out = append(out, r)
	}
	if rows.Err() != nil {
		return nil, ErrStore
	}
	return out, nil
}

// load returns the pending review, or ErrForbidden when the user does not hold
// all of the actions on it.
func (s *Service) load(ctx context.Context, userID, reviewID string, actions ...action.Type) (Review, error) {
	if userID == "" || reviewID == "" {
		return Review{}, ErrForbidden
	}
	found, err := s.query(ctx, oneQuery, sql.Named("id", reviewID))
	if err != nil {
		return Review{}, err
	}
	if len(found) != 1 {
		return Review{}, ErrForbidden
	}
	for _, a := range actions {
		if !s.auth.Allowed(ctx, userID, found[0].ProjectID, found[0].ID, a) {
			return Review{}, ErrForbidden
		}
	}
	return found[0], nil
}

func (s *Service) audit(ctx context.Context, op, userID string, r Review, runEvenIfBlocked bool) error {
	if err := s.emit.Emit(ctx, Event{Op: op, ReviewID: r.ID, UserID: userID, ProjectID: r.ProjectID, TargetID: r.TargetID, RuleID: r.RuleID, RunEvenIfBlocked: runEvenIfBlocked}); err != nil {
		return ErrAudit
	}
	return nil
}

// List returns the oldest pending reviews of a project, MaxList at most,
// without their commands.
func (s *Service) List(ctx context.Context, userID, projectID string) ([]Review, error) {
	if userID == "" || projectID == "" || !s.auth.Allowed(ctx, userID, projectID, "", action.List) {
		return nil, ErrForbidden
	}
	return s.query(ctx, listQuery, sql.Named("project", projectID), sql.Named("max", MaxList))
}

// Get returns a pending review and its command. The view is audited before the
// command is returned. It returns ErrNoCommand when none is stored.
func (s *Service) Get(ctx context.Context, userID, reviewID string) (Review, reviewdb.CommandView, error) {
	fail := func(err error) (Review, reviewdb.CommandView, error) { return Review{}, reviewdb.CommandView{}, err }
	r, err := s.load(ctx, userID, reviewID, action.Read, action.Approve)
	if err != nil {
		return fail(err)
	}
	view, err := s.command(ctx, reviewID)
	if err != nil {
		return fail(err)
	}
	if err := s.audit(ctx, OpView, userID, r, false); err != nil {
		return fail(err)
	}
	return r, view, nil
}

func (s *Service) command(ctx context.Context, reviewID string) (reviewdb.CommandView, error) {
	view, err := s.commands.Get(ctx, reviewID)
	switch {
	case errors.Is(err, reviewdb.ErrNotFound):
		return reviewdb.CommandView{}, ErrNoCommand
	case err != nil:
		return reviewdb.CommandView{}, ErrStore
	}
	return view, nil
}

// Decide approves or denies a pending review. The user must hold that action
// on it and must not be its requester. It is approved only when
// its command is stored with nothing masked; it can always be denied. The
// decision is audited before it is made.
func (s *Service) Decide(ctx context.Context, userID, reviewID string, approve bool) error {
	return s.decide(ctx, userID, reviewID, approve, false)
}

// ApproveEvenIfBlocked is an approval that also covers the command if the
// analyzer rates it block when it is run. It returns ErrNotAnalyzer for a
// review of any other rule, and then decides nothing.
func (s *Service) ApproveEvenIfBlocked(ctx context.Context, userID, reviewID string) error {
	return s.decide(ctx, userID, reviewID, true, true)
}

func (s *Service) decide(ctx context.Context, userID, reviewID string, approve, evenIfBlocked bool) error {
	need := action.Deny
	if approve {
		need = action.Approve
	}
	r, err := s.load(ctx, userID, reviewID, need)
	if err != nil {
		return err
	}
	if userID == r.RequesterID {
		return ErrForbidden
	}
	if evenIfBlocked && !aianalyzer.IsReviewRuleId(r.RuleID) {
		return ErrNotAnalyzer
	}
	op := OpDeny
	if approve {
		op = OpApprove
		view, err := s.command(ctx, reviewID)
		if err != nil {
			return err
		}
		if view.Masked {
			return ErrMasked
		}
	}
	if err := s.audit(ctx, op, userID, r, evenIfBlocked); err != nil {
		return err
	}
	if evenIfBlocked {
		err = s.reviews.ApproveEvenIfBlocked(ctx, reviewID, userID)
	} else {
		err = s.reviews.Decide(ctx, reviewID, userID, approve)
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, reviewdb.ErrNotPending), errors.Is(err, reviewdb.ErrExpired), errors.Is(err, reviewdb.ErrNotFound):
		return ErrForbidden
	}
	return ErrStore
}
