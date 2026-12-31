// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbooks

import (
	"context"
	"errors"
	"time"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/runbook"
	"github.com/paktek123/hadd/internal/runbook/approvalstore"
	"github.com/paktek123/hadd/internal/runbook/runaccess"
	"github.com/paktek123/hadd/internal/runbook/runrequest"
	"github.com/paktek123/hadd/internal/types/action"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// defaultRunTTL is how long a request lasts when the caller does not say.
const defaultRunTTL = time.Hour

// Runs is the store of runbook runs (runrequest.Service).
type Runs interface {
	Request(ctx context.Context, r runrequest.Request) (string, error)
	List(ctx context.Context, userID, projectID string, mayDecide func(runbookID string) bool) ([]runrequest.Summary, error)
	Show(ctx context.Context, userID, approvalID string) (runrequest.View, error)
	Decide(ctx context.Context, userID, approvalID string, approve bool) error
}

type runDeciderKey struct{}

// RunAuthorizer says who may decide a run: a user with the approve action on
// its runbook. It answers only for the caller of the request being served.
type RunAuthorizer struct{ reader db.Reader }

var _ runaccess.Authorizer = (*RunAuthorizer)(nil)

// NewRunAuthorizer returns a RunAuthorizer.
func NewRunAuthorizer(r db.Reader) *RunAuthorizer { return &RunAuthorizer{reader: r} }

type decider struct {
	caller Caller
	svc    *Service
}

// CanDecide implements runaccess.Authorizer.
func (a *RunAuthorizer) CanDecide(ctx context.Context, userID, projectID, approvalID string) bool {
	d, ok := ctx.Value(runDeciderKey{}).(decider)
	if !ok || userID == "" || d.caller.UserId != userID || a.reader == nil {
		return false
	}
	runbookID, ok := runrequest.RunbookID(ctx, a.reader, approvalID)
	return ok && d.svc.allowed(d.caller, projectID, runbookID, action.Approve)
}

// WithRuns serves the run RPCs. Without it they are unimplemented.
func (g *GRPCService) WithRuns(runs Runs) *GRPCService {
	g.runs = runs
	return g
}

// runCaller authenticates a run RPC and puts the caller where RunAuthorizer
// finds it.
func (g *GRPCService) runCaller(ctx context.Context) (context.Context, Caller, error) {
	if g.runs == nil {
		return ctx, Caller{}, status.Error(codes.Unimplemented, "running a runbook is not available")
	}
	c, err := g.caller(ctx)
	if err != nil {
		return ctx, Caller{}, err
	}
	return context.WithValue(ctx, runDeciderKey{}, decider{caller: c, svc: g.svc}), c, nil
}

// runErr maps an error of the run store to a status with a fixed message.
func runErr(err error) error {
	switch {
	case errors.Is(err, runrequest.ErrForbidden):
		return status.Error(codes.PermissionDenied, "forbidden")
	case errors.Is(err, runrequest.ErrRunbook):
		return status.Error(codes.InvalidArgument, "the runbook can not be run on this target")
	case errors.Is(err, runrequest.ErrParameters):
		return status.Error(codes.InvalidArgument, "the runbook refused the parameters")
	case errors.Is(err, runrequest.ErrExists):
		return status.Error(codes.AlreadyExists, "the session already has a run")
	case errors.Is(err, runrequest.ErrChanged):
		return status.Error(codes.FailedPrecondition, "the run is no longer what was asked for")
	case errors.Is(err, runrequest.ErrNotUsable), errors.Is(err, runaccess.ErrNotPending):
		return status.Error(codes.FailedPrecondition, "the run can not be changed any more")
	case errors.Is(err, runaccess.ErrRevealed):
		return status.Error(codes.FailedPrecondition, "the values have already been shown to you")
	case errors.Is(err, runaccess.ErrNotSeen):
		return status.Error(codes.FailedPrecondition, "see the values of the run before approving it")
	case errors.Is(err, runrequest.ErrFetch):
		return status.Error(codes.FailedPrecondition, "the pinned script could not be fetched")
	default:
		return status.Error(codes.Internal, "internal error")
	}
}

// RequestRunbookRun needs the execute action on the runbook. The session must
// be the caller's own.
func (g *GRPCService) RequestRunbookRun(ctx context.Context, req *services.RequestRunbookRunRequest) (*services.RequestRunbookRunResponse, error) {
	ctx, c, err := g.runCaller(ctx)
	if err != nil {
		return nil, err
	}
	d, err := g.svc.repo.Get(ctx, req.GetId())
	switch {
	case errors.Is(err, runbook.ErrNotFound):
		return nil, grpcErr(ErrForbidden)
	case err != nil:
		return nil, grpcErr(mapErr(err))
	case !g.svc.allowed(c, d.ScopeId, d.Id, action.Execute):
		return nil, grpcErr(ErrForbidden)
	}
	ttl := defaultRunTTL
	if s := req.GetTtlSeconds(); s != 0 {
		ttl = time.Duration(s) * time.Second
	}
	if ttl > approvalstore.MaxTTL {
		return nil, status.Error(codes.InvalidArgument, "ttl_seconds may not be more than 7 days")
	}
	id, err := g.runs.Request(ctx, runrequest.Request{
		UserID: c.UserId, RunbookID: d.Id, SessionID: req.GetSessionId(), Params: req.GetParameters(), TTL: ttl,
	})
	if err != nil {
		return nil, runErr(err)
	}
	return &services.RequestRunbookRunResponse{RunId: id}, nil
}

// ListRunbookRuns returns the runs of one project scope that the caller asked
// for or may approve.
func (g *GRPCService) ListRunbookRuns(ctx context.Context, req *services.ListRunbookRunsRequest) (*services.ListRunbookRunsResponse, error) {
	ctx, c, err := g.runCaller(ctx)
	if err != nil {
		return nil, err
	}
	scopeID := req.GetScopeId()
	if !scopeIdShape.MatchString(scopeID) {
		return nil, status.Error(codes.InvalidArgument, "scope_id is required")
	}
	runs, err := g.runs.List(ctx, c.UserId, scopeID, func(runbookID string) bool {
		return g.svc.allowed(c, scopeID, runbookID, action.Approve)
	})
	if err != nil {
		return nil, runErr(err)
	}
	out := &services.ListRunbookRunsResponse{}
	for _, r := range runs {
		out.Items = append(out.Items, &services.RunbookRunSummary{
			Id: r.ID, RunbookId: r.RunbookID, RequesterId: r.RequesterID, SessionId: r.SessionID, TargetId: r.TargetID,
			Status: r.Status, CreatedTime: timestamppb.New(r.Created), ExpirationTime: timestamppb.New(r.Expires),
		})
	}
	return out, nil
}

// ShowRunbookRun returns a waiting run and its values to its requester or an
// approver, once for each.
func (g *GRPCService) ShowRunbookRun(ctx context.Context, req *services.ShowRunbookRunRequest) (*services.ShowRunbookRunResponse, error) {
	ctx, c, err := g.runCaller(ctx)
	if err != nil {
		return nil, err
	}
	v, err := g.runs.Show(ctx, c.UserId, req.GetId())
	if err != nil {
		return nil, runErr(err)
	}
	out := &services.ShowRunbookRunResponse{
		Id: v.ApprovalID, RunbookId: v.RunbookID, Name: v.Name, RequesterId: v.RequesterID,
		SessionId: v.SessionID, TargetId: v.TargetID, Repository: v.Repository, CommitSha: v.CommitSHA,
		ScriptPath: v.ScriptPath, ScriptSha256: v.ScriptSHA256,
	}
	for _, p := range v.Parameters {
		out.Parameters = append(out.Parameters, &services.RunbookRunParameter{
			Name: p.Name, Value: p.Value, DefaultValue: p.Default, HasDefault: p.HasDefault,
		})
	}
	return out, nil
}

// DecideRunbookRun approves or denies another user's run.
func (g *GRPCService) DecideRunbookRun(ctx context.Context, req *services.DecideRunbookRunRequest) (*services.DecideRunbookRunResponse, error) {
	ctx, c, err := g.runCaller(ctx)
	if err != nil {
		return nil, err
	}
	if err := g.runs.Decide(ctx, c.UserId, req.GetId(), req.GetApprove()); err != nil {
		return nil, runErr(err)
	}
	return &services.DecideRunbookRunResponse{}, nil
}
