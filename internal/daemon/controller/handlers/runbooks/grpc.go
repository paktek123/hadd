// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbooks

import (
	"context"
	"errors"
	"strings"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/runbooks"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/runbook"
	"github.com/paktek123/hadd/internal/types/action"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// CallerResolver resolves the authenticated caller and its grants from the
// request context only, never from request fields. An error means
// unauthenticated.
type CallerResolver interface {
	Caller(ctx context.Context) (Caller, error)
}

// GRPCService adapts Service to services.RunbookServiceServer for the read,
// delete, create and update operations. Create and update accept only a pin
// (see CreateRunbook). It is NOT registered in the controller.
type GRPCService struct {
	services.UnimplementedRunbookServiceServer
	svc     *Service
	callers CallerResolver
	// runs is nil until WithRuns.
	runs Runs
}

var _ services.RunbookServiceServer = (*GRPCService)(nil)

// NewGRPCService requires both dependencies (fail closed).
func NewGRPCService(svc *Service, callers CallerResolver) (*GRPCService, error) {
	if svc == nil || callers == nil {
		return nil, errors.New("runbooks: service and caller resolver are required")
	}
	return &GRPCService{svc: svc, callers: callers}, nil
}

func grpcErr(err error) error {
	switch {
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrNotFound):
		// Not found is reported as forbidden so existence is not leaked.
		return status.Error(codes.PermissionDenied, "forbidden")
	case errors.Is(err, ErrInvalid):
		return status.Error(codes.InvalidArgument, "invalid request")
	case errors.Is(err, ErrConflict):
		return status.Error(codes.Aborted, "conflict")
	default:
		return status.Error(codes.Internal, "internal error")
	}
}

func (g *GRPCService) caller(ctx context.Context) (Caller, error) {
	c, err := g.callers.Caller(ctx)
	if err != nil {
		return Caller{}, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	return c, nil
}

// toPB converts a stored definition. The script body is never part of a
// StoredDefinition, so it cannot be returned.
func toPB(d runbook.StoredDefinition) *pb.Runbook {
	out := &pb.Runbook{
		Id: d.Id, ScopeId: d.ScopeId, Name: d.Name, Description: d.Description,
		Interpreter: d.Interpreter, CommitSha: d.SourceCommitSHA, ScriptPath: d.ScriptPath,
		ScriptSha256: d.ScriptSHA256, Version: d.Version, Repository: d.Repository,
		Selector: &pb.RunbookTargetSelector{
			AllTargets: d.Selector.AllTargets, TargetIds: append([]string(nil), d.Selector.TargetIDs...),
			ScopeIds: append([]string(nil), d.Selector.ScopeIDs...),
		},
	}
	for _, p := range d.Parameters {
		out.Parameters = append(out.Parameters, &pb.RunbookParameter{
			Name: p.Name, Type: string(p.Type), Regex: p.Regex,
			AllowedValues: append([]string(nil), p.AllowedValues...), Min: p.Min, Max: p.Max,
			// MaxLength is an int in the domain type; clamp so a negative value
			// cannot wrap around when converted to uint32.
			MaxLength: uint32(max(p.MaxLength, 0)), Required: p.Required,
			Default: p.Default, HasDefault: p.HasDefault,
		})
	}
	return out
}

// item converts a stored definition and lists what the caller may do with it,
// so that a client can offer only those actions. Every request is still checked
// on its own.
func (g *GRPCService) item(c Caller, d runbook.StoredDefinition) *pb.Runbook {
	out := toPB(d)
	for _, a := range []action.Type{action.Read, action.Update, action.Delete, action.Execute, action.Approve} {
		if g.svc.allowed(c, d.ScopeId, d.Id, a) {
			out.AuthorizedActions = append(out.AuthorizedActions, a.String())
		}
	}
	return out
}

func fromPB(scopeId string, in *pb.Runbook, version uint32) PinnedRequest {
	r := PinnedRequest{
		ScopeId: scopeId, Name: in.GetName(), Description: in.GetDescription(), Interpreter: in.GetInterpreter(),
		CommitSHA: in.GetCommitSha(), ScriptPath: in.GetScriptPath(), Version: version,
		Repository: in.GetRepository(),
	}
	if sel := in.GetSelector(); sel != nil {
		r.Selector = runbook.TargetSelector{
			AllTargets: sel.GetAllTargets(),
			TargetIDs:  append([]string(nil), sel.GetTargetIds()...), ScopeIDs: append([]string(nil), sel.GetScopeIds()...),
		}
	}
	for _, p := range in.GetParameters() {
		r.Parameters = append(r.Parameters, runbook.Parameter{
			Name: p.GetName(), Type: runbook.ParamType(p.GetType()), Regex: p.GetRegex(),
			AllowedValues: append([]string(nil), p.GetAllowedValues()...),
			Min:           p.Min, Max: p.Max, MaxLength: int(p.GetMaxLength()),
			Required: p.GetRequired(), Default: p.GetDefault(), HasDefault: p.GetHasDefault(),
		})
	}
	return r
}

// CreateRunbook accepts only the pin (commit, script path), metadata and
// parameter definitions. Without a repository the result is unverified: run and
// approval refuse it.
// Output-only fields in the item (id, script_sha256, version) are ignored.
func (g *GRPCService) CreateRunbook(ctx context.Context, req *services.CreateRunbookRequest) (*services.CreateRunbookResponse, error) {
	c, err := g.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetItem() == nil {
		return nil, status.Error(codes.InvalidArgument, "item is required")
	}
	d, err := g.svc.CreatePinned(ctx, c, fromPB(req.GetItem().GetScopeId(), req.GetItem(), 0))
	if err != nil {
		return nil, grpcErr(err)
	}
	return &services.CreateRunbookResponse{Item: g.item(c, d)}, nil
}

// UpdateRunbook replaces the definition with the item at the item's version; a
// partial update is not supported. Changing commit or path resets it to
// unverified.
func (g *GRPCService) UpdateRunbook(ctx context.Context, req *services.UpdateRunbookRequest) (*services.UpdateRunbookResponse, error) {
	c, err := g.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetItem() == nil || req.GetId() == "" || req.GetItem().GetVersion() == 0 {
		return nil, status.Error(codes.InvalidArgument, "id, item and item.version are required")
	}
	if !isFullReplacement(req.GetUpdateMask().GetPaths()) {
		return nil, status.Error(codes.InvalidArgument, "partial updates are not supported; send the whole definition, which replaces the stored one")
	}
	d, err := g.svc.UpdatePinned(ctx, c, req.GetId(), fromPB("", req.GetItem(), req.GetItem().GetVersion()))
	if err != nil {
		return nil, grpcErr(err)
	}
	return &services.UpdateRunbookResponse{Item: g.item(c, d)}, nil
}

// isFullReplacement reports whether an update mask is compatible with replacing
// the whole definition. The HTTP gateway fills the mask of a PATCH with the
// fields present in the body, so it is accepted only when it is empty or names
// known item fields including every required one. Anything else is a partial
// update.
func isFullReplacement(paths []string) bool {
	if len(paths) == 0 {
		return true
	}
	seen := map[string]bool{}
	for _, p := range paths {
		field, _, _ := strings.Cut(p, ".")
		switch field {
		case "scope_id", "name", "description", "interpreter", "commit_sha", "script_path", "parameters", "selector", "version", "repository":
			seen[field] = true
		default:
			return false
		}
	}
	return seen["name"] && seen["interpreter"] && seen["commit_sha"] && seen["script_path"]
}

// GetRunbook implements services.RunbookServiceServer.
func (g *GRPCService) GetRunbook(ctx context.Context, req *services.GetRunbookRequest) (*services.GetRunbookResponse, error) {
	c, err := g.caller(ctx)
	if err != nil {
		return nil, err
	}
	d, err := g.svc.Get(ctx, c, req.GetId())
	if err != nil {
		return nil, grpcErr(err)
	}
	return &services.GetRunbookResponse{Item: g.item(c, d)}, nil
}

// ListRunbooks lists one scope; recursive listing is not supported. The list is
// not paginated: the response is always "complete".
func (g *GRPCService) ListRunbooks(ctx context.Context, req *services.ListRunbooksRequest) (*services.ListRunbooksResponse, error) {
	if req.GetScopeId() == "" || req.GetRecursive() {
		return nil, status.Error(codes.InvalidArgument, "a single scope id is required")
	}
	c, err := g.caller(ctx)
	if err != nil {
		return nil, err
	}
	filter, err := handlers.NewFilter(ctx, req.GetFilter())
	if err != nil {
		// The parse error is not returned: it echoes the expression.
		return nil, status.Error(codes.InvalidArgument, "invalid filter")
	}
	ds, err := g.svc.List(ctx, c, req.GetScopeId())
	if err != nil {
		return nil, grpcErr(err)
	}
	out := &services.ListRunbooksResponse{ResponseType: "complete"}
	for _, d := range ds {
		if item := g.item(c, d); filter.Match(item) {
			out.Items = append(out.Items, item)
		}
	}
	return out, nil
}

// DeleteRunbook implements services.RunbookServiceServer. DeleteRunbookRequest
// has no version field, so deletes are unconditional (grants and audit still
// apply).
func (g *GRPCService) DeleteRunbook(ctx context.Context, req *services.DeleteRunbookRequest) (*services.DeleteRunbookResponse, error) {
	c, err := g.caller(ctx)
	if err != nil {
		return nil, err
	}
	if err := g.svc.Delete(ctx, c, req.GetId()); err != nil {
		return nil, grpcErr(err)
	}
	return &services.DeleteRunbookResponse{}, nil
}
