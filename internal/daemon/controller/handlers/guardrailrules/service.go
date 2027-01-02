// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package guardrailrules serves the API of stored guardrail rules
// (docs/rfc/guardrails.md). Every write goes through guardrails.Admin, which
// authorizes it, keeps the separation of duties and audits it. Only rules that
// sessions can enforce are accepted.
package guardrailrules

import (
	"context"
	"errors"
	"slices"
	"strings"
	"unicode"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/guardrailrules"
	"github.com/paktek123/hadd/globals"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/types/action"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Caller is the authenticated user of one request.
type Caller struct {
	UserId string
	// Allowed reports whether an explicit guardrail-rule grant permits the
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
	// InjectedSsh is true for an ssh target with an injected application
	// credential, the only kind a session enforces guardrails on.
	InjectedSsh bool
	// Database is true for a postgres, mysql or mssql target, whose statements a
	// session enforces deny rules on, and, for postgres and mysql,
	// require_review rules.
	Database bool
}

// ErrNoTarget means the target does not exist.
var ErrNoTarget = errors.New("guardrailrules: no such target")

// Targets looks targets up.
type Targets interface {
	Lookup(ctx context.Context, id string) (Target, error)
}

// Store is the rule store. *ruledb.Repository implements it.
type Store interface {
	guardrails.RuleRepository
	ListRecords(ctx context.Context, scopeId string) ([]guardrails.StoredRuleRecord, error)
	ListForProject(ctx context.Context, projectId string) ([]guardrails.Rule, []string, error)
	Holds(ctx context.Context, userId string, targetIds []string) (bool, error)
}

// Config holds the dependencies of a Service. All are required.
type Config struct {
	Store   Store
	Targets Targets
	Callers Callers
	Audit   func(ctx context.Context, c guardrails.RuleChange) error
	NewId   func(ctx context.Context) (string, error)
}

// Service implements pbs.GuardrailRuleServiceServer.
type Service struct {
	pbs.UnimplementedGuardrailRuleServiceServer
	c Config
}

var _ pbs.GuardrailRuleServiceServer = (*Service)(nil)

// New returns a Service.
func New(c Config) (*Service, error) {
	if c.Store == nil || c.Targets == nil || c.Callers == nil || c.Audit == nil || c.NewId == nil {
		return nil, errors.New("guardrailrules: a dependency is missing")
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
func (s *Service) admin(ctx context.Context, c Caller) *guardrails.Admin {
	return &guardrails.Admin{
		Repo: s.c.Store,
		Allowed: func(_ context.Context, _, scopeId string, verb guardrails.Verb) (bool, error) {
			switch verb {
			case guardrails.VerbCreate:
				return c.Allowed(scopeId, "", action.Create), nil
			case guardrails.VerbUpdate:
				return c.Allowed(scopeId, "", action.Update), nil
			case guardrails.VerbDelete:
				return c.Allowed(scopeId, "", action.Delete), nil
			}
			return false, nil
		},
		Covered: func(ctx context.Context, _ string, r guardrails.Rule) (bool, error) {
			return s.covered(ctx, c, r)
		},
		Audit: s.c.Audit,
		NewID: func() (string, error) { return s.c.NewId(ctx) },
	}
}

// covered reports whether the caller has, or could authorize, a session the
// rule applies to.
func (s *Service) covered(ctx context.Context, c Caller, r guardrails.Rule) (bool, error) {
	sel := r.Selectors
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
func fromPB(in *pb.GuardrailRule) (guardrails.Rule, error) {
	if in.GetAllTargets() || len(in.GetScopeIds())+len(in.GetRoleIds())+len(in.GetPrincipalIds()) > 0 {
		return guardrails.Rule{}, invalidArg("all_targets, scope_ids, role_ids and principal_ids are not yet supported; name targets in target_ids")
	}
	if !oneLine(in.GetName(), 256) || !oneLine(in.GetDescription(), 1024) {
		return guardrails.Rule{}, invalidArg("name (at most 256 bytes) and description (at most 1024 bytes) must be one line of text")
	}
	ids := slices.Clone(in.GetTargetIds())
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) == 0 || len(ids) > maxTargets || slices.ContainsFunc(ids, func(id string) bool {
		return (!strings.HasPrefix(id, "tssh_") && !isDatabaseId(id)) || !oneLine(id, 64)
	}) {
		return guardrails.Rule{}, invalidArg("target_ids must name from 1 to 100 ssh, postgres, mysql or mssql targets")
	}
	// The SQL Server relay holds no statement for review. A disabled rule is
	// refused too, so that enabling one never needs a second look here.
	if guardrails.Action(in.GetAction()) != guardrails.ActionDeny && slices.ContainsFunc(ids, isMssqlId) {
		return guardrails.Rule{}, invalidArg("a rule that names an mssql target can only deny; require_review is not yet supported for it")
	}
	return guardrails.Rule{
		ScopeID: in.GetScopeId(), Name: in.GetName(), Description: in.GetDescription(),
		Match:     guardrails.Match{Kind: guardrails.MatchKind(in.GetMatchKind()), Pattern: in.GetPattern()},
		Action:    guardrails.Action(in.GetAction()),
		Selectors: guardrails.Selectors{TargetIDs: ids},
		Message:   in.GetMessage(), Enabled: in.GetEnabled(),
	}, nil
}

const maxTargets = 100

func isDatabaseId(id string) bool {
	return strings.HasPrefix(id, globals.PostgresTargetPrefix+"_") || strings.HasPrefix(id, globals.MysqlTargetPrefix+"_") ||
		isMssqlId(id)
}

func isMssqlId(id string) bool {
	return strings.HasPrefix(id, globals.MssqlTargetPrefix+"_")
}

func oneLine(s string, limit int) bool {
	return len(s) <= limit && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// enforceable refuses an enabled rule that a session could not enforce: a
// target outside the rule's scope or without an injected credential, or more
// rules on a target than a worker accepts.
func (s *Service) enforceable(ctx context.Context, r guardrails.Rule) error {
	if !r.Enabled {
		return nil
	}
	refused := invalidArg("every target must be a postgres, mysql or mssql target, or an ssh target with an injected application credential, in the scope of the rule")
	for _, id := range r.Selectors.TargetIDs {
		t, err := s.c.Targets.Lookup(ctx, id)
		switch {
		case errors.Is(err, ErrNoTarget):
			return refused
		case err != nil:
			return errInternal
		case (!t.InjectedSsh && !t.Database) || (r.ScopeID != "global" && r.ScopeID != t.ProjectId && r.ScopeID != t.OrgId):
			return refused
		}
		stored, _, err := s.c.Store.ListForProject(ctx, t.ProjectId)
		if err != nil {
			return errInternal
		}
		applied := []guardrails.Rule{r}
		for _, o := range stored {
			if o.ID != r.ID && o.Enabled && slices.Contains(o.Selectors.TargetIDs, id) {
				applied = append(applied, o)
			}
		}
		if _, err := guardrails.EncodeRules(applied); err != nil || len(applied) > guardrails.DefaultMaxRules {
			return invalidArg("a target would have more or larger rules than a session accepts")
		}
	}
	return nil
}

// adminErr maps the errors of guardrails.Admin. Their text holds fixed reasons
// and rule ids only.
func adminErr(err error) error {
	switch {
	case errors.Is(err, guardrails.ErrForbidden), errors.Is(err, guardrails.ErrNotFound):
		return errForbidden
	case errors.Is(err, guardrails.ErrSeparation):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, guardrails.ErrInvalidRule):
		return invalidArg(err.Error())
	}
	return errInternal
}

func toPB(rec guardrails.StoredRuleRecord) *pb.GuardrailRule {
	r := rec.Rule
	return &pb.GuardrailRule{
		Id: r.ID, ScopeId: r.ScopeID, Name: r.Name, Description: r.Description,
		MatchKind: string(r.Match.Kind), Pattern: r.Match.Pattern, Action: string(r.Action),
		TargetIds: r.Selectors.TargetIDs, AllTargets: r.Selectors.AllTargets, ScopeIds: r.Selectors.ScopeIDs,
		RoleIds: r.Selectors.RoleIDs, PrincipalIds: r.Selectors.PrincipalIDs,
		Message: r.Message, Enabled: r.Enabled, Version: rec.Version,
	}
}

// load returns a rule the caller may act on. A missing rule and one the caller
// may not act on are both forbidden, so existence is not leaked.
func (s *Service) load(ctx context.Context, c Caller, id string, a action.Type) (guardrails.StoredRuleRecord, error) {
	rec, err := s.c.Store.Get(ctx, id)
	switch {
	case errors.Is(err, guardrails.ErrNotFound):
		return rec, errForbidden
	case err != nil:
		return rec, errInternal
	case !c.Allowed(rec.Rule.ScopeID, rec.Rule.ID, a):
		return guardrails.StoredRuleRecord{}, errForbidden
	}
	return rec, nil
}

// GetGuardrailRule implements pbs.GuardrailRuleServiceServer.
func (s *Service) GetGuardrailRule(ctx context.Context, req *pbs.GetGuardrailRuleRequest) (*pbs.GetGuardrailRuleResponse, error) {
	c, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	rec, err := s.load(ctx, c, req.GetId(), action.Read)
	if err != nil {
		return nil, err
	}
	return &pbs.GetGuardrailRuleResponse{Item: toPB(rec)}, nil
}

// ListGuardrailRules lists the rules one scope owns that the caller may read.
func (s *Service) ListGuardrailRules(ctx context.Context, req *pbs.ListGuardrailRulesRequest) (*pbs.ListGuardrailRulesResponse, error) {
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
	out := &pbs.ListGuardrailRulesResponse{}
	for _, rec := range recs {
		if c.Allowed(rec.Rule.ScopeID, rec.Rule.ID, action.Read) {
			out.Items = append(out.Items, toPB(rec))
		}
	}
	return out, nil
}

// CreateGuardrailRule implements pbs.GuardrailRuleServiceServer.
func (s *Service) CreateGuardrailRule(ctx context.Context, req *pbs.CreateGuardrailRuleRequest) (*pbs.CreateGuardrailRuleResponse, error) {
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
	return &pbs.CreateGuardrailRuleResponse{Uri: "guardrail-rules/" + rec.Rule.ID, Item: toPB(rec)}, nil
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
		case "id", "scope_id", "name", "description", "match_kind", "pattern", "action", "target_ids",
			"all_targets", "scope_ids", "role_ids", "principal_ids", "message", "enabled", "version":
			seen[field] = true
		default:
			return false
		}
	}
	return seen["match_kind"] && seen["pattern"] && seen["action"] && seen["target_ids"] && seen["enabled"]
}

// UpdateGuardrailRule replaces the rule with the item at the item's version.
func (s *Service) UpdateGuardrailRule(ctx context.Context, req *pbs.UpdateGuardrailRuleRequest) (*pbs.UpdateGuardrailRuleResponse, error) {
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
		return nil, invalidArg("partial updates are not supported; send match_kind, pattern, action, target_ids, enabled and every other field to keep")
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
	return &pbs.UpdateGuardrailRuleResponse{Item: toPB(rec)}, nil
}

// DeleteGuardrailRule implements pbs.GuardrailRuleServiceServer.
func (s *Service) DeleteGuardrailRule(ctx context.Context, req *pbs.DeleteGuardrailRuleRequest) (*pbs.DeleteGuardrailRuleResponse, error) {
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
	return &pbs.DeleteGuardrailRuleResponse{}, nil
}
