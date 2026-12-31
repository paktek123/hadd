// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runrequest

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/runbook"
	"github.com/paktek123/hadd/internal/util"
)

// Finisher records how started runs finished.
type Finisher struct {
	s *Service
}

// NewFinisher returns a Finisher. events receives the finished event of a run.
func NewFinisher(r db.Reader, w db.Writer, events runbook.Emitter) (*Finisher, error) {
	if util.IsNil(r) || util.IsNil(w) || util.IsNil(events) {
		return nil, ErrStore
	}
	return &Finisher{s: &Service{Deps: Deps{Reader: r, Writer: w, Events: events}, now: time.Now}}, nil
}

// Finish records the outcome of the run of a session, once, as reported by the
// worker the run was sent to. ErrForbidden means that worker was sent no run
// of the session. A repeated report is accepted and changes nothing. Nothing is
// recorded when the audit event can not be written, so the report can be sent
// again.
func (f *Finisher) Finish(ctx context.Context, sessionID, workerID string, outcome runbook.Outcome) error {
	switch outcome {
	case runbook.OutcomeSuccess, runbook.OutcomeFailure, runbook.OutcomeUnknown, runbook.OutcomeNotRun:
	default:
		return ErrForbidden
	}
	if sessionID == "" || workerID == "" {
		return ErrForbidden
	}
	var approvalID, runbookID, commit, script, names, requester, target string
	found, err := f.s.row(ctx, finishedRunQuery,
		[]any{sql.Named("session", sessionID), sql.Named("worker", workerID)},
		&approvalID, &runbookID, &commit, &script, &names, &requester, &target)
	switch {
	case err != nil:
		return err
	case !found:
		return ErrForbidden
	}
	ev, err := runbook.NewEvent(runbook.EventInput{
		Type: runbook.EventRunFinished, RunbookId: runbookID, CommitSHA: commit, ScriptSHA256: script,
		ParamNames: strings.Fields(names), PrincipalId: requester, TargetId: target, SessionId: sessionID,
		Outcome: outcome, Timestamp: f.s.now().UTC(),
	})
	if err != nil {
		return ErrAudit
	}
	auditFailed := false
	_, err = f.s.Writer.DoTx(ctx, 0, db.ExpBackoff{}, func(_ db.Reader, w db.Writer) error {
		n, err := w.Exec(ctx, insertFinishQuery, []any{sql.Named("approval", approvalID), sql.Named("outcome", string(outcome))})
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		if err := f.s.Events.Emit(ctx, ev); err != nil {
			auditFailed = true
			return err
		}
		return nil
	})
	switch {
	case auditFailed:
		return ErrAudit
	case err != nil:
		return ErrStore
	}
	return nil
}
