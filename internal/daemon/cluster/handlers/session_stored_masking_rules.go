// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"slices"

	"github.com/paktek123/hadd/internal/errors"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/masking"
)

// storedMaskingRuleSource reads the stored masking rules that may apply to a
// target of a project, with the scopes that own them. *ruledb.Repository of
// internal/masking implements it.
type storedMaskingRuleSource interface {
	ListForProject(ctx context.Context, projectId string) ([]masking.Rule, []string, error)
}

// SetStoredMaskingRuleSource installs the stored masking rules. It is called
// once, before the service is registered.
func (ws *workerServiceServer) SetStoredMaskingRuleSource(s storedMaskingRuleSource) {
	ws.storedMaskingRules = s
}

// applicableStoredMaskingRules returns the enabled stored rules that select a
// session of userId on targetId, all of which must be stored session state. The
// controller decides the selection, so each returned rule selects all targets:
// a worker does not know the scopes a session is in.
//
// It fails closed: rules that cannot be read, or whose selection cannot be
// decided, are an error. Errors carry no rule content.
func (ws *workerServiceServer) applicableStoredMaskingRules(ctx context.Context, targetId, projectId, userId string) ([]masking.Rule, error) {
	const op = "handlers.(workerServiceServer).applicableStoredMaskingRules"
	if ws.storedMaskingRules == nil {
		return nil, nil
	}
	rules, scopes, err := ws.storedMaskingRules.ListForProject(ctx, projectId)
	if err != nil {
		return nil, errors.New(ctx, errors.Internal, op, "stored masking rules could not be read")
	}
	var out []masking.Rule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		sel := r.AppliesTo
		selected := sel.AllTargets ||
			slices.Contains(sel.TargetIDs, targetId) ||
			(userId != "" && slices.Contains(sel.PrincipalIDs, userId)) ||
			slices.ContainsFunc(sel.ScopeIDs, func(id string) bool { return slices.Contains(scopes, id) })
		if !selected {
			// Roles are not resolved here, and a principal selector needs a
			// user: neither can be read as "does not apply".
			if len(sel.RoleIDs) > 0 || (userId == "" && len(sel.PrincipalIDs) > 0) {
				return nil, errors.New(ctx, errors.Internal, op, "stored masking rule selectors cannot be evaluated")
			}
			continue
		}
		r.AppliesTo = masking.Selectors{AllTargets: true}
		out = append(out, r)
	}
	return out, nil
}

// addStoredMaskingRules returns sets with the applicable stored rules added to
// the masking set, which is created when the configuration requires none.
// Stored rules only add redactions, and one that reuses the id of a configured
// rule refuses the session. sets is not modified.
func (ws *workerServiceServer) addStoredMaskingRules(ctx context.Context, sets *services.SessionRuleSets, targetId, projectId, userId string) (*services.SessionRuleSets, error) {
	const op = "handlers.(workerServiceServer).addStoredMaskingRules"
	stored, err := ws.applicableStoredMaskingRules(ctx, targetId, projectId, userId)
	if err != nil {
		return nil, err
	}
	if len(stored) == 0 {
		return sets, nil
	}
	refused := func() (*services.SessionRuleSets, error) {
		// The cause is not wrapped: it can name rule content.
		return nil, errors.New(ctx, errors.Internal, op, "stored masking rules could not be compiled")
	}

	out := &services.SessionRuleSets{}
	var rules []masking.Rule
	for _, s := range sets.GetRuleSets() {
		if s.GetKind() != services.SessionRuleSet_KIND_MASKING {
			out.RuleSets = append(out.RuleSets, s)
			continue
		}
		configured, err := masking.DecodeRules(s.GetCompiledSet(), masking.Limits{})
		if err != nil {
			return refused()
		}
		rules = append(rules, configured...)
	}
	rules = append(rules, stored...)
	// Compile refuses duplicate ids, invalid rules and more rules than a
	// worker accepts. Every rule is selected and enabled so that each one is
	// checked.
	all := slices.Clone(rules)
	for i := range all {
		all[i].AppliesTo = masking.Selectors{AllTargets: true}
		all[i].Enabled = true
	}
	if _, err := masking.Compile(all, masking.SessionInfo{}, masking.Limits{}); err != nil {
		return refused()
	}
	compiled, err := masking.EncodeRules(rules)
	if err != nil {
		return refused()
	}
	out.RuleSets = append(out.RuleSets, &services.SessionRuleSet{
		Kind:        services.SessionRuleSet_KIND_MASKING,
		CompiledSet: compiled,
		SetHash:     masking.HashRules(rules),
	})
	return out, nil
}

// requireStoredMaskingRuleSupport refuses a connection that stored masking
// rules apply to from a worker that does not say it enforces rule sets.
func (ws *workerServiceServer) requireStoredMaskingRuleSupport(ctx context.Context, targetId, projectId, userId string, ruleSets bool) error {
	const op = "handlers.(workerServiceServer).requireStoredMaskingRuleSupport"
	stored, err := ws.applicableStoredMaskingRules(ctx, targetId, projectId, userId)
	if err != nil {
		return err
	}
	if len(stored) > 0 && !ruleSets {
		return errors.New(ctx, errors.InvalidParameter, op, "the worker does not support the rule sets this target requires")
	}
	return nil
}
