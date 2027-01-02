// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"slices"

	"github.com/paktek123/hadd/internal/errors"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
)

// storedRuleSource reads the stored guardrail rules that may apply to a target
// of a project, with the scopes that own them. *ruledb.Repository implements
// it.
type storedRuleSource interface {
	ListForProject(ctx context.Context, projectId string) ([]guardrails.Rule, []string, error)
}

// SetStoredRuleSource installs the stored guardrail rules. It is called once,
// before the service is registered.
func (ws *workerServiceServer) SetStoredRuleSource(s storedRuleSource) {
	ws.storedRules = s
}

// applicableStoredRules returns the enabled stored rules that select a session
// of userId on targetId, all of which must be stored session state. The
// controller decides the selection, so each returned rule selects all targets:
// a worker does not know the scopes a session is in.
//
// It fails closed: rules that cannot be read, or whose selection cannot be
// decided, are an error. Errors carry no rule content.
func (ws *workerServiceServer) applicableStoredRules(ctx context.Context, targetId, projectId, userId string) ([]guardrails.Rule, error) {
	const op = "handlers.(workerServiceServer).applicableStoredRules"
	if ws.storedRules == nil {
		return nil, nil
	}
	rules, scopes, err := ws.storedRules.ListForProject(ctx, projectId)
	if err != nil {
		return nil, errors.New(ctx, errors.Internal, op, "stored guardrail rules could not be read")
	}
	var out []guardrails.Rule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		sel := r.Selectors
		selected := sel.AllTargets ||
			slices.Contains(sel.TargetIDs, targetId) ||
			(userId != "" && slices.Contains(sel.PrincipalIDs, userId)) ||
			slices.ContainsFunc(sel.ScopeIDs, func(id string) bool { return slices.Contains(scopes, id) })
		if !selected {
			// Roles are not resolved here, and a principal selector needs a
			// user: neither can be read as "does not apply".
			if len(sel.RoleIDs) > 0 || (userId == "" && len(sel.PrincipalIDs) > 0) {
				return nil, errors.New(ctx, errors.Internal, op, "stored guardrail rule selectors cannot be evaluated")
			}
			continue
		}
		r.Selectors = guardrails.Selectors{AllTargets: true}
		out = append(out, r)
	}
	return out, nil
}

// addStoredRules returns sets with the applicable stored rules added to the
// guardrails set, which is created when the configuration requires none. Stored
// rules only add denials, and one that reuses the id of a configured rule
// refuses the session. sets is not modified.
func (ws *workerServiceServer) addStoredRules(ctx context.Context, sets *services.SessionRuleSets, targetId, projectId, userId string) (*services.SessionRuleSets, error) {
	const op = "handlers.(workerServiceServer).addStoredRules"
	stored, err := ws.applicableStoredRules(ctx, targetId, projectId, userId)
	if err != nil {
		return nil, err
	}
	if len(stored) == 0 {
		return sets, nil
	}
	refused := func() (*services.SessionRuleSets, error) {
		// The cause is not wrapped: it can name rule content.
		return nil, errors.New(ctx, errors.Internal, op, "stored guardrail rules could not be compiled")
	}

	out := &services.SessionRuleSets{}
	var rules []guardrails.Rule
	for _, s := range sets.GetRuleSets() {
		if s.GetKind() != services.SessionRuleSet_KIND_GUARDRAILS {
			out.RuleSets = append(out.RuleSets, s)
			continue
		}
		configured, err := guardrails.DecodeRules(s.GetCompiledSet(), guardrails.Limits{})
		if err != nil {
			return refused()
		}
		rules = append(rules, configured...)
	}
	rules = append(rules, stored...)
	// Compile refuses duplicate ids, invalid rules and more rules than a
	// worker accepts. Every rule is selected so that each one is checked.
	all := slices.Clone(rules)
	for i := range all {
		all[i].Selectors = guardrails.Selectors{AllTargets: true}
	}
	// The configured rules may hold require_review ones.
	if _, err := guardrails.Compile(all, guardrails.SessionInfo{}, guardrails.Limits{ReviewsSupported: true}); err != nil {
		return refused()
	}
	compiled, err := guardrails.EncodeRules(rules)
	if err != nil {
		return refused()
	}
	out.RuleSets = append(out.RuleSets, &services.SessionRuleSet{
		Kind:        services.SessionRuleSet_KIND_GUARDRAILS,
		CompiledSet: compiled,
		SetHash:     guardrails.HashRules(rules),
	})
	return out, nil
}

// requireStoredRuleSupport refuses a connection that stored rules apply to from
// a worker that does not say it enforces rule sets, or, for a database target,
// that it applies guardrails to database statements and, for a require_review
// rule, holds them for review.
func (ws *workerServiceServer) requireStoredRuleSupport(ctx context.Context, targetId, projectId, userId string, ruleSets, databaseGuardrails, databaseReviews bool) error {
	const op = "handlers.(workerServiceServer).requireStoredRuleSupport"
	stored, err := ws.applicableStoredRules(ctx, targetId, projectId, userId)
	if err != nil {
		return err
	}
	if len(stored) > 0 && (!ruleSets || (isDatabaseTarget(targetId) && !databaseGuardrails)) {
		return errors.New(ctx, errors.InvalidParameter, op, "the worker does not support the rule sets this target requires")
	}
	// The stored rules returned above all apply to this session.
	if !databaseReviews && holdsStatements(targetId) && reviewRuleMayApply(stored, targetId) {
		return errors.New(ctx, errors.InvalidParameter, op, msgNoReviews)
	}
	return nil
}
