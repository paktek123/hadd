// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package maskingrules serves the API of stored masking rules
// (docs/rfc/masking.md). Every write goes through masking.Admin, which
// authorizes it, keeps the separation of duties and audits it. Only rules that
// sessions can enforce are accepted.
package maskingrules

import (
	"context"
	"errors"
	"slices"
	"strings"
	"unicode"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/maskingrules"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/masking"
	"github.com/paktek123/hadd/internal/types/action"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Caller is the authenticated user of one request.
type Caller struct {
	UserId string
	// Allowed reports whether an explicit masking-rule grant permits the
	// action on the rule collection of the scope (id empty) or on a rule.
	Allowed func(scopeId, id string, a action.Type) bool
	// CanConnect reports whether the user's roles let them authorize a session
	// on the target. An error means it cannot be told.
	CanConnect func(t Target) (bool, error)
}

// Callers authenticates requests.
type Callers interface {
	Caller(ctx context.Context) (Caller, error)
}

// Target is what the service needs to know of a target.
type Target struct {
	Id, ProjectId, OrgId string
	// Masked is true for a target whose sessions a worker can mask: ssh with an
	// injected application credential, http, postgres and mysql.
	Masked bool
}

// ErrNoTarget means the target does not exist.
var ErrNoTarget = errors.New("maskingrules: no such target")

// Targets looks targets up.
type Targets interface {
	Lookup(ctx context.Context, id string) (Target, error)
}

// Store is the rule store. *ruledb.Repository implements it.
type Store interface {
	masking.RuleRepository
	ListRecords(ctx context.Context, scopeId string) ([]masking.StoredRuleRecord, error)
	ListForProject(ctx context.Context, projectId string) ([]masking.Rule, []string, error)
	Holds(ctx context.Context, userId string, targetIds []string) (bool, error)
}

// Config holds the dependencies of a Service. All are required.
type Config struct {
	Store   Store
	Targets Targets
	Callers Callers
	Audit   func(ctx context.Context, c masking.RuleChange) error
	NewId   func(ctx context.Context) (string, error)
}

// Service implements pbs.MaskingRuleServiceServer.
type Service struct {
	pbs.UnimplementedMaskingRuleServiceServer
	c Config
}

var _ pbs.MaskingRuleServiceServer = (*Service)(nil)

// New returns a Service.
func New(c Config) (*Service, error) {
	if c.Store == nil || c.Targets == nil || c.Callers == nil || c.Audit == nil || c.NewId == nil {
		return nil, errors.New("maskingrules: a dependency is missing")
	}
	return &Service{c: c}, nil
}

// Fixed messages. None holds request data.
var (
	errForbidden = status.Error(codes.PermissionDenied, "forbidden")
	errInternal  = status.Error(codes.Internal, "internal error")
)

func invalidArg(msg string) error { return status.Error(codes.InvalidArgument, msg) }

func (s *Service) caller(ctx context.Context) (Caller, error) {
	c, err := s.c.Callers.Caller(ctx)
	if err != nil || c.UserId == "" || c.Allowed == nil || c.CanConnect == nil {
		return Caller{}, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	return c, nil
}

// admin builds the rule administration for one request.
func (s *Service) admin(ctx context.Context, c Caller) *masking.Admin {
	return &masking.Admin{
		Repo: s.c.Store,
		Allowed: func(_ context.Context, _, scopeId string, verb masking.Verb) (bool, error) {
			switch verb {
			case masking.VerbCreate:
				return c.Allowed(scopeId, "", action.Create), nil
			case masking.VerbUpdate:
				return c.Allowed(scopeId, "", action.Update), nil
			case masking.VerbDelete:
				return c.Allowed(scopeId, "", action.Delete), nil
			}
			return false, nil
		},
		Covered: func(ctx context.Context, _ string, r masking.Rule) (bool, error) {
			return s.covered(ctx, c, r)
		},
		Audit: s.c.Audit,
		NewID: func() (string, error) { return s.c.NewId(ctx) },
	}
}

// covered reports whether the caller has, or could authorize, a session the
// rule applies to.
func (s *Service) covered(ctx context.Context, c Caller, r masking.Rule) (bool, error) {
	sel := r.AppliesTo
	// The API writes target ids only. What else a rule covers cannot be told.
	if sel.AllTargets || len(sel.ScopeIDs)+len(sel.RoleIDs)+len(sel.PrincipalIDs) > 0 {
		return true, nil
	}
	for _, id := range sel.TargetIDs {
		t, err := s.c.Targets.Lookup(ctx, id)
		if errors.Is(err, ErrNoTarget) {
			continue
		}
		if err != nil {
			return false, err
		}
		ok, err := c.CanConnect(t)
		if err != nil || ok {
			return ok, err
		}
	}
	return s.c.Store.Holds(ctx, c.UserId, sel.TargetIDs)
}

// fromPB converts a request item. It refuses every setting that sessions do
// not enforce.
func fromPB(in *pb.MaskingRule) (masking.Rule, error) {
	if in.GetAllTargets() || len(in.GetScopeIds())+len(in.GetRoleIds())+len(in.GetPrincipalIds()) > 0 {
		return masking.Rule{}, invalidArg("all_targets, scope_ids, role_ids and principal_ids are not yet supported; name targets in target_ids")
	}
	if !oneLine(in.GetName(), 256) || !oneLine(in.GetDescription(), 1024) {
		return masking.Rule{}, invalidArg("name (at most 256 bytes) and description (at most 1024 bytes) must be one line of text")
	}
	if in.GetDetector() != string(masking.KindRegex) && in.GetRegex() != "" {
		return masking.Rule{}, invalidArg(`regex is only allowed with the "regex" detector`)
	}
	ids := slices.Clone(in.GetTargetIds())
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) == 0 || len(ids) > maxTargets || slices.ContainsFunc(ids, func(id string) bool { return id == "" || !oneLine(id, 64) }) {
		return masking.Rule{}, invalidArg("target_ids must name from 1 to 100 targets")
	}
	return masking.Rule{
		ScopeID: in.GetScopeId(), Name: in.GetName(), Description: in.GetDescription(),
		Detector: masking.DetectorKind(in.GetDetector()), Regex: in.GetRegex(), Replacement: in.GetReplacement(),
		AppliesTo: masking.Selectors{TargetIDs: ids}, Enabled: in.GetEnabled(),
	}, nil
}

const maxTargets = 100

func oneLine(s string, limit int) bool {
	return len(s) <= limit && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// enforceable refuses an enabled rule that a session could not enforce: a
// target outside the rule's scope or of a kind no worker masks, or more stored
// rules on a target than a worker accepts.
func (s *Service) enforceable(ctx context.Context, r masking.Rule) error {
	if !r.Enabled {
		return nil
	}
	refused := invalidArg("every target must be an http, postgres or mysql target, or an ssh target with an injected application credential, in the scope of the rule")
	for _, id := range r.AppliesTo.TargetIDs {
		t, err := s.c.Targets.Lookup(ctx, id)
		switch {
		case errors.Is(err, ErrNoTarget):
			return refused
		case err != nil:
			return errInternal
		case !t.Masked || (r.ScopeID != "global" && r.ScopeID != t.ProjectId && r.ScopeID != t.OrgId):
			return refused
		}
		stored, _, err := s.c.Store.ListForProject(ctx, t.ProjectId)
		if err != nil {
			return errInternal
		}
		applied := []masking.Rule{r}
		for _, o := range stored {
			if o.ID != r.ID && o.Enabled && slices.Contains(o.AppliesTo.TargetIDs, id) {
				applied = append(applied, o)
			}
		}
		if _, err := masking.EncodeRules(applied); err != nil || len(applied) > masking.DefaultMaxRules {
			return invalidArg("a target would have more or larger rules than a session accepts")
		}
	}
	return nil
}

// adminErr maps the errors of masking.Admin. Their text holds fixed reasons
// and rule ids only.
func adminErr(err error) error {
	switch {
	case errors.Is(err, masking.ErrForbidden), errors.Is(err, masking.ErrNotFound):
		return errForbidden
	case errors.Is(err, masking.ErrSeparation):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, masking.ErrInvalidRule):
		return invalidArg(err.Error())
	}
	return errInternal
}

func toPB(rec masking.StoredRuleRecord) *pb.MaskingRule {
	r := rec.Rule
	return &pb.MaskingRule{
		Id: r.ID, ScopeId: r.ScopeID, Name: r.Name, Description: r.Description,
		Detector: string(r.Detector), Regex: r.Regex, Replacement: r.Replacement,
		TargetIds: r.AppliesTo.TargetIDs, AllTargets: r.AppliesTo.AllTargets, ScopeIds: r.AppliesTo.ScopeIDs,
		RoleIds: r.AppliesTo.RoleIDs, PrincipalIds: r.AppliesTo.PrincipalIDs,
		Enabled: r.Enabled, Version: rec.Version,
	}
}

// load returns a rule the caller may act on. A missing rule and one the caller
// may not act on are both forbidden, so existence is not leaked.
func (s *Service) load(ctx context.Context, c Caller, id string, a action.Type) (masking.StoredRuleRecord, error) {
	rec, err := s.c.Store.Get(ctx, id)
	switch {
	case errors.Is(err, masking.ErrNotFound):
		return rec, errForbidden
	case err != nil:
		return rec, errInternal
	case !c.Allowed(rec.Rule.ScopeID, rec.Rule.ID, a):
		return masking.StoredRuleRecord{}, errForbidden
	}
	return rec, nil
}

// GetMaskingRule implements pbs.MaskingRuleServiceServer.
func (s *Service) GetMaskingRule(ctx context.Context, req *pbs.GetMaskingRuleRequest) (*pbs.GetMaskingRuleResponse, error) {
	c, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	rec, err := s.load(ctx, c, req.GetId(), action.Read)
	if err != nil {
		return nil, err
	}
	return &pbs.GetMaskingRuleResponse{Item: toPB(rec)}, nil
}

// ListMaskingRules lists the rules one scope owns that the caller may read.
func (s *Service) ListMaskingRules(ctx context.Context, req *pbs.ListMaskingRulesRequest) (*pbs.ListMaskingRulesResponse, error) {
	c, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetScopeId() == "" {
		return nil, invalidArg("scope_id is required")
	}
	if !c.Allowed(req.GetScopeId(), "", action.List) {
		return nil, errForbidden
	}
	recs, err := s.c.Store.ListRecords(ctx, req.GetScopeId())
	if err != nil {
		return nil, errInternal
	}
	out := &pbs.ListMaskingRulesResponse{}
	for _, rec := range recs {
		if c.Allowed(rec.Rule.ScopeID, rec.Rule.ID, action.Read) {
			out.Items = append(out.Items, toPB(rec))
		}
	}
	return out, nil
}

// CreateMaskingRule implements pbs.MaskingRuleServiceServer.
func (s *Service) CreateMaskingRule(ctx context.Context, req *pbs.CreateMaskingRuleRequest) (*pbs.CreateMaskingRuleResponse, error) {
	c, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	// Authorized before the targets are looked up.
	if scopeId := req.GetItem().GetScopeId(); scopeId == "" || !c.Allowed(scopeId, "", action.Create) {
		return nil, errForbidden
	}
	r, err := fromPB(req.GetItem())
	if err != nil {
		return nil, err
	}
	if err := s.enforceable(ctx, r); err != nil {
		return nil, err
	}
	rec, err := s.admin(ctx, c).Create(ctx, c.UserId, r)
	if err != nil {
		return nil, adminErr(err)
	}
	return &pbs.CreateMaskingRuleResponse{Uri: "masking-rules/" + rec.Rule.ID, Item: toPB(rec)}, nil
}

// fullReplacement reports whether an update mask, which the HTTP gateway fills
// from the fields of the body, is compatible with replacing the whole rule.
func fullReplacement(paths []string) bool {
	if len(paths) == 0 {
		return true
	}
	seen := map[string]bool{}
	for _, p := range paths {
		field, _, _ := strings.Cut(p, ".")
		switch field {
		case "id", "scope_id", "name", "description", "detector", "regex", "replacement", "target_ids",
			"all_targets", "scope_ids", "role_ids", "principal_ids", "enabled", "version":
			seen[field] = true
		default:
			return false
		}
	}
	return seen["detector"] && seen["target_ids"] && seen["enabled"]
}

// UpdateMaskingRule replaces the rule with the item at the item's version.
func (s *Service) UpdateMaskingRule(ctx context.Context, req *pbs.UpdateMaskingRuleRequest) (*pbs.UpdateMaskingRuleResponse, error) {
	c, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetItem().GetVersion() == 0 || req.GetId() == "" {
		return nil, invalidArg("id and item.version are required")
	}
	old, err := s.load(ctx, c, req.GetId(), action.Update)
	if err != nil {
		return nil, err
	}
	if !fullReplacement(req.GetUpdateMask().GetPaths()) {
		return nil, invalidArg("partial updates are not supported; send detector, target_ids, enabled and every other field to keep")
	}
	r, err := fromPB(req.GetItem())
	if err != nil {
		return nil, err
	}
	r.ID = old.Rule.ID
	if r.ScopeID == "" {
		r.ScopeID = old.Rule.ScopeID
	}
	if r.ScopeID != old.Rule.ScopeID {
		return nil, invalidArg("the scope of a rule cannot change")
	}
	if err := s.enforceable(ctx, r); err != nil {
		return nil, err
	}
	rec, err := s.admin(ctx, c).Update(ctx, c.UserId, r, req.GetItem().GetVersion())
	if err != nil {
		return nil, adminErr(err)
	}
	return &pbs.UpdateMaskingRuleResponse{Item: toPB(rec)}, nil
}

// DeleteMaskingRule implements pbs.MaskingRuleServiceServer.
func (s *Service) DeleteMaskingRule(ctx context.Context, req *pbs.DeleteMaskingRuleRequest) (*pbs.DeleteMaskingRuleResponse, error) {
	c, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetVersion() == 0 {
		return nil, invalidArg("version is required")
	}
	if err := s.admin(ctx, c).Delete(ctx, c.UserId, req.GetId(), req.GetVersion()); err != nil {
		return nil, adminErr(err)
	}
	return &pbs.DeleteMaskingRuleResponse{}, nil
}
