// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/runbooks"
	"github.com/paktek123/hadd/internal/db"
	herrors "github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/runbook"
	runbookdb "github.com/paktek123/hadd/internal/runbook/db"
	"github.com/paktek123/hadd/internal/runbook/source/gitfetch"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// runbookAuditEmitter records runbook writes in the audit log. It writes only
// identifiers, the operation, the version, the timestamp and, for pin-only
// writes, the commit SHA and parameter names (runbooks.WriteEvent has no script
// or free-text field).
type runbookAuditEmitter struct {
	write func(ctx context.Context, op event.Op, operation string) error
}

var _ runbooks.Emitter = runbookAuditEmitter{}

// Emit implements runbooks.Emitter. A missing writer or a failed write is an
// error, so the change is refused. The error carries no content.
func (e runbookAuditEmitter) Emit(ctx context.Context, ev runbooks.WriteEvent) error {
	if e.write == nil {
		return herrors.New(ctx, herrors.InvalidParameter, "controller.(runbookAuditEmitter).Emit", "runbook emitter has no writer")
	}
	operation := fmt.Sprintf("runbook.%s runbook_id=%s scope_id=%s principal_id=%s version=%d at=%s",
		ev.Op, ev.RunbookId, ev.ScopeId, ev.PrincipalId, ev.Version, ev.Timestamp.UTC().Format(time.RFC3339))
	// Pin-only writes: which commit and which parameters, never values.
	if ev.CommitSHA != "" {
		operation += " commit_sha=" + ev.CommitSHA
	}
	if ev.Repository != "" {
		operation += " repository=" + ev.Repository
	}
	if len(ev.ParamNames) > 0 {
		operation += " param_names=[" + strings.Join(ev.ParamNames, " ") + "]"
	}
	if err := e.write(ctx, "controller.runbookAudit", operation); err != nil {
		return herrors.New(ctx, herrors.Internal, "controller.(runbookAuditEmitter).Emit", "runbook audit record could not be written")
	}
	return nil
}

// runbookWrapper exposes GetRunbook, ListRunbooks, DeleteRunbook and the
// pin-only CreateRunbook and UpdateRunbook of the adapter. Each of those calls
// the adapter, which checks the explicit runbook grant (CreatePinned and
// UpdatePinned check the create and update actions), and the run RPCs, which
// check execute and approve. Anything else stays Unimplemented: embedding the
// Unimplemented server guarantees that (Refs #279).
type runbookWrapper struct {
	pbs.UnimplementedRunbookServiceServer
	inner *runbooks.GRPCService
}

func (r runbookWrapper) GetRunbook(ctx context.Context, req *pbs.GetRunbookRequest) (*pbs.GetRunbookResponse, error) {
	resp, err := r.inner.GetRunbook(ctx, req)
	return resp, toAPIStatusErr(err)
}

func (r runbookWrapper) ListRunbooks(ctx context.Context, req *pbs.ListRunbooksRequest) (*pbs.ListRunbooksResponse, error) {
	resp, err := r.inner.ListRunbooks(ctx, req)
	return resp, toAPIStatusErr(err)
}

func (r runbookWrapper) CreateRunbook(ctx context.Context, req *pbs.CreateRunbookRequest) (*pbs.CreateRunbookResponse, error) {
	resp, err := r.inner.CreateRunbook(ctx, req)
	return resp, toAPIStatusErr(err)
}

func (r runbookWrapper) UpdateRunbook(ctx context.Context, req *pbs.UpdateRunbookRequest) (*pbs.UpdateRunbookResponse, error) {
	resp, err := r.inner.UpdateRunbook(ctx, req)
	return resp, toAPIStatusErr(err)
}

func (r runbookWrapper) DeleteRunbook(ctx context.Context, req *pbs.DeleteRunbookRequest) (*pbs.DeleteRunbookResponse, error) {
	resp, err := r.inner.DeleteRunbook(ctx, req)
	return resp, toAPIStatusErr(err)
}

func (r runbookWrapper) RequestRunbookRun(ctx context.Context, req *pbs.RequestRunbookRunRequest) (*pbs.RequestRunbookRunResponse, error) {
	resp, err := r.inner.RequestRunbookRun(ctx, req)
	return resp, toAPIStatusErr(err)
}

func (r runbookWrapper) ListRunbookRuns(ctx context.Context, req *pbs.ListRunbookRunsRequest) (*pbs.ListRunbookRunsResponse, error) {
	resp, err := r.inner.ListRunbookRuns(ctx, req)
	return resp, toAPIStatusErr(err)
}

func (r runbookWrapper) ShowRunbookRun(ctx context.Context, req *pbs.ShowRunbookRunRequest) (*pbs.ShowRunbookRunResponse, error) {
	resp, err := r.inner.ShowRunbookRun(ctx, req)
	return resp, toAPIStatusErr(err)
}

func (r runbookWrapper) DecideRunbookRun(ctx context.Context, req *pbs.DecideRunbookRunRequest) (*pbs.DecideRunbookRunResponse, error) {
	resp, err := r.inner.DecideRunbookRun(ctx, req)
	return resp, toAPIStatusErr(err)
}

// apiStatusErr carries both a *handlers.ApiError, which the controller's
// errorInterceptor and the HTTP gateway turn into the right HTTP status, and
// the original gRPC status, so gRPC clients still see the same code.
type apiStatusErr struct {
	api *handlers.ApiError
	st  *status.Status
}

func (e apiStatusErr) Error() string              { return e.api.Error() }
func (e apiStatusErr) Unwrap() error              { return e.api }
func (e apiStatusErr) GRPCStatus() *status.Status { return e.st }

// toAPIStatusErr converts the gRPC status errors returned by the runbooks
// adapter into API errors. Without it the HTTP gateway reports every failure,
// including "unauthenticated" and "forbidden", as HTTP 500. The messages are
// the adapter's fixed strings, never request data.
// The default branch below forwards st.Message(); that is safe only because
// the adapter's messages are fixed strings, so keep it that way.
func toAPIStatusErr(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		st = status.New(codes.Internal, "internal error")
	}
	var base error
	switch st.Code() {
	case codes.Unauthenticated:
		base = handlers.UnauthenticatedError()
	case codes.PermissionDenied:
		base = handlers.ForbiddenError()
	default:
		base = handlers.ApiErrorWithCodeAndMessage(st.Code(), "%s", st.Message())
	}
	var api *handlers.ApiError
	if !errors.As(base, &api) {
		return err
	}
	return apiStatusErr{api: api, st: st}
}

// newRunbookServer builds the runbook server (get, list, delete and pin-only
// create/update; the run RPCs are unimplemented until buildRunbookServer adds
// the run store). It returns nil when any dependency is missing (fail closed:
// the API is not registered).
func newRunbookServer(repo runbook.Repository, emit runbooks.Emitter, callers runbooks.CallerResolver, opt ...runbooks.Option) pbs.RunbookServiceServer {
	if repo == nil || emit == nil || callers == nil {
		return nil
	}
	svc, err := runbooks.NewService(repo, emit, opt...)
	if err != nil {
		return nil
	}
	g, err := runbooks.NewGRPCService(svc, callers)
	if err != nil {
		return nil
	}
	return runbookWrapper{inner: g}
}

// buildRunbookServer builds the DB-backed server. A failure is reported as a
// system event with a fixed reason and leaves the API unregistered.
func buildRunbookServer(ctx context.Context, rw *db.Db, k *kms.Kms, repositories []config.RunbookRepository) pbs.RunbookServiceServer {
	const op = "controller.buildRunbookServer"
	repo, err := runbookdb.NewRepository(ctx, rw, rw, k)
	if err != nil {
		event.WriteSysEvent(ctx, op, "runbook API not registered", "reason", "repository could not be built")
		return nil
	}
	var opts []runbooks.Option
	if len(repositories) > 0 {
		v, err := runbookVerifier(repositories)
		if err != nil {
			event.WriteSysEvent(ctx, op, "runbook API not registered", "reason", "repositories could not be built")
			return nil
		}
		opts = append(opts, runbooks.WithScriptVerifier(v))
	}
	runs, err := buildRunbookRuns(rw, k, repo, repositories)
	if err != nil {
		event.WriteSysEvent(ctx, op, "runbook API not registered", "reason", "run store could not be built")
		return nil
	}
	srv := newRunbookServer(repo, runbookAuditEmitter{write: writeFeatureAudit}, runbooks.NewVerifiedCallerResolver(), opts...)
	w, ok := srv.(runbookWrapper)
	if !ok {
		event.WriteSysEvent(ctx, op, "runbook API not registered", "reason", "service could not be built")
		return srv
	}
	w.inner.WithRuns(runs)
	return srv
}

// runbookVerifier builds the verifier over the configured repositories.
func runbookVerifier(repositories []config.RunbookRepository) (runbooks.ScriptVerifier, error) {
	f, err := runbookFetcher(repositories)
	if err != nil {
		return nil, err
	}
	scopes := make(map[string][]string, len(repositories))
	for _, r := range repositories {
		scopes[r.Name] = r.Scopes
	}
	return runbooks.NewVerifier(f, scopes)
}

// runbookFetcher reads scripts from the configured repositories.
func runbookFetcher(repositories []config.RunbookRepository) (*gitfetch.Fetcher, error) {
	repos := make(map[string]gitfetch.Repository, len(repositories))
	for _, r := range repositories {
		repos[r.Name] = gitfetch.Repository{URL: r.URL, Ref: r.Ref, Username: r.Username, PasswordRef: r.PasswordRef, AllowCIDRs: r.AllowCIDRs}
	}
	return gitfetch.New(repos)
}
