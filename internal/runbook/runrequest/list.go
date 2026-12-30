// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runrequest

import (
	"context"
	"database/sql"
	"time"

	"github.com/paktek123/hadd/internal/db"
)

// Statuses of a run in a Summary.
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusDenied   = "denied"
	StatusUsed     = "used"
	StatusExpired  = "expired"
)

// maxListed bounds the runs one List returns, newest first.
const maxListed = 1000

const (
	listQuery = `
select r.approval_id, r.runbook_id, a.requester_id, r.session_id, coalesce(s.target_id, ''),
       case when a.state = 'consumed' then 'used'
            when a.state in ('pending', 'approved') and a.expire_time <= now() then 'expired'
            else a.state
       end,
       a.create_time, a.expire_time
  from runbook_run r
  join runbook_approval a on a.public_id = r.approval_id
  join session s on s.public_id = r.session_id
 where s.project_id = @project
 order by a.create_time desc, r.approval_id
 limit @limit`

	runbookQuery = `
select runbook_id from runbook_run where approval_id = @approval`
)

// Summary is a run without its parameter values.
type Summary struct {
	ID, RunbookID, RequesterID, SessionID, TargetID, Status string
	Created, Expires                                        time.Time
}

// List returns the runs of a project that the user asked for, and those of the
// runbooks mayDecide accepts.
func (s *Service) List(ctx context.Context, userID, projectID string, mayDecide func(runbookID string) bool) ([]Summary, error) {
	if userID == "" || projectID == "" || mayDecide == nil {
		return nil, ErrForbidden
	}
	rows, err := s.Reader.Query(ctx, listQuery, []any{sql.Named("project", projectID), sql.Named("limit", maxListed)})
	if err != nil {
		return nil, ErrStore
	}
	defer rows.Close()
	var out []Summary
	for rows.Next() {
		var r Summary
		if err := rows.Scan(&r.ID, &r.RunbookID, &r.RequesterID, &r.SessionID, &r.TargetID, &r.Status, &r.Created, &r.Expires); err != nil {
			return nil, ErrStore
		}
		if r.RequesterID == userID || mayDecide(r.RunbookID) {
			out = append(out, r)
		}
	}
	if rows.Err() != nil {
		return nil, ErrStore
	}
	return out, nil
}

// RunbookID returns the runbook of a run, for an Authorizer.
func RunbookID(ctx context.Context, reader db.Reader, approvalID string) (string, bool) {
	rows, err := reader.Query(ctx, runbookQuery, []any{sql.Named("approval", approvalID)})
	if err != nil {
		return "", false
	}
	defer rows.Close()
	var id string
	if !rows.Next() || rows.Scan(&id) != nil {
		return "", false
	}
	return id, true
}
