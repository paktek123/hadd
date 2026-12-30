// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/runbooks"
	"github.com/paktek123/hadd/internal/db"
	herrors "github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/runbook"
	runbookdb "github.com/paktek123/hadd/internal/runbook/db"
	"github.com/paktek123/hadd/internal/runbook/runaccess"
	"github.com/paktek123/hadd/internal/runbook/runrequest"
	"github.com/paktek123/hadd/internal/runbook/source"
)

// runbookRunAuditEmitter records the events of runbook runs in the audit log. A
// run event holds ids, the commit, the script hash and parameter names, never a
// value.
type runbookRunAuditEmitter struct {
	enabled func(context.Context) bool
	write   func(ctx context.Context, op event.Op, operation string) error
}

var _ runbook.Emitter = runbookRunAuditEmitter{}

// Emit implements runbook.Emitter. It fails when audit events are off, so that
// no run happens unrecorded.
func (e runbookRunAuditEmitter) Emit(ctx context.Context, ev runbook.Event) error {
	const op = "controller.(runbookRunAuditEmitter).Emit"
	if e.write == nil || e.enabled == nil || !e.enabled(ctx) {
		return herrors.New(ctx, herrors.InvalidParameter, op, "runbook runs need audit events")
	}
	operation := fmt.Sprintf("%s runbook_id=%s commit_sha=%s script_sha256=%s principal_id=%s target_id=%s session_id=%s",
		ev.Type, ev.RunbookId, ev.CommitSHA, ev.ScriptSHA256, ev.PrincipalId, ev.TargetId, ev.SessionId)
	if len(ev.ParamNames) > 0 {
		operation += " param_names=[" + strings.Join(ev.ParamNames, " ") + "]"
	}
	if ev.Outcome != runbook.OutcomeNone {
		operation += " outcome=" + string(ev.Outcome)
	}
	operation += " at=" + ev.Timestamp.UTC().Format(time.RFC3339)
	if err := e.write(ctx, "controller.runbookRunAudit", operation); err != nil {
		return herrors.New(ctx, herrors.Internal, op, "runbook audit record could not be written")
	}
	return nil
}

// runbookAccessAuditEmitter records who was shown and who decided a run. An
// event holds ids and parameter names, never a value.
type runbookAccessAuditEmitter struct {
	enabled func(context.Context) bool
	write   func(ctx context.Context, op event.Op, operation string) error
}

var _ runaccess.Emitter = runbookAccessAuditEmitter{}

// Emit implements runaccess.Emitter. It fails when audit events are off.
func (e runbookAccessAuditEmitter) Emit(ctx context.Context, ev runaccess.Event) error {
	const op = "controller.(runbookAccessAuditEmitter).Emit"
	if e.write == nil || e.enabled == nil || !e.enabled(ctx) {
		return herrors.New(ctx, herrors.InvalidParameter, op, "runbook runs need audit events")
	}
	operation := fmt.Sprintf("runbook.run_%s approval_id=%s principal_id=%s scope_id=%s",
		ev.Op, ev.ApprovalID, ev.UserID, ev.ProjectID)
	if len(ev.ParamNames) > 0 {
		operation += " param_names=[" + strings.Join(ev.ParamNames, " ") + "]"
	}
	if err := e.write(ctx, "controller.runbookRunAudit", operation); err != nil {
		return herrors.New(ctx, herrors.Internal, op, "runbook audit record could not be written")
	}
	return nil
}

// buildRunbookRuns builds what the run RPCs use.
func buildRunbookRuns(rw *db.Db, k *kms.Kms, definitions runrequest.Definitions, repositories []config.RunbookRepository) (*runrequest.Service, error) {
	fetcher, err := runbookFetcher(repositories)
	if err != nil {
		return nil, err
	}
	return runrequest.New(runrequest.Deps{
		Reader: rw, Writer: rw, Kms: k, Definitions: definitions, Fetcher: fetcher,
		Events:     runbookRunAuditEmitter{enabled: auditEnabled, write: writeFeatureAudit},
		Access:     runbookAccessAuditEmitter{enabled: auditEnabled, write: writeFeatureAudit},
		Authorizer: runbooks.NewRunAuthorizer(rw),
	})
}

// buildRunbookStarter builds what a worker's connection request needs to start
// an approved run, and the fetcher of its script.
func buildRunbookStarter(ctx context.Context, rw *db.Db, k *kms.Kms, repositories []config.RunbookRepository) (*runrequest.Starter, source.Fetcher, error) {
	definitions, err := runbookdb.NewRepository(ctx, rw, rw, k)
	if err != nil {
		return nil, nil, err
	}
	fetcher, err := runbookFetcher(repositories)
	if err != nil {
		return nil, nil, err
	}
	starter, err := runrequest.NewStarter(runrequest.Deps{
		Reader: rw, Writer: rw, Kms: k, Definitions: definitions, Fetcher: fetcher,
		Events: runbookRunAuditEmitter{enabled: auditEnabled, write: writeFeatureAudit},
	})
	if err != nil {
		return nil, nil, err
	}
	return starter, fetcher, nil
}
