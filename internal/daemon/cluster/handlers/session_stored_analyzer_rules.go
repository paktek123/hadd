// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"slices"

	"github.com/paktek123/hadd/internal/aianalyzer"
	"github.com/paktek123/hadd/internal/credential"
	"github.com/paktek123/hadd/internal/errors"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/ssh"
)

// maxAnalyzerSetBytes is the largest analyzer rule set a worker accepts
// (rulesets.MaxSetBytes).
const maxAnalyzerSetBytes = 64 * 1024

// storedAnalyzerRuleSource reads the enabled stored analyzer rules that name a
// target of a project. *ruledb.Repository of internal/aianalyzer implements it.
type storedAnalyzerRuleSource interface {
	ListForTarget(ctx context.Context, projectId, targetId string) ([]aianalyzer.PolicyRule, error)
}

// SetStoredAnalyzerRuleSource installs the stored analyzer rules. allowed is
// the analyzer_api_rules setting of the controller: without it a target that a
// stored rule names gets no session. It is called once, before the service is
// registered.
func (ws *workerServiceServer) SetStoredAnalyzerRuleSource(s storedAnalyzerRuleSource, allowed bool) {
	ws.storedAnalyzerRules, ws.storedAnalyzerAllowed = s, allowed
}

// analyzerEnforceable reports whether a worker applies the analyzer to the
// sessions of the target: an ssh target with an injected credential.
func (ws *workerServiceServer) analyzerEnforceable(ctx context.Context, targetId string) bool {
	if target.SubtypeFromId(targetId) != ssh.Subtype || ws.targetRepoFn == nil {
		return false
	}
	repo, err := ws.targetRepoFn()
	if err != nil || repo == nil {
		return false
	}
	t, err := repo.LookupTarget(ctx, targetId)
	if err != nil || t == nil {
		return false
	}
	return slices.ContainsFunc(t.GetCredentialSources(), func(s target.CredentialSource) bool {
		return s.CredentialPurpose() == credential.InjectedApplicationPurpose
	})
}

// applicableStoredAnalyzerRules returns the stored rules of a session on
// targetId, which must be stored session state.
//
// It fails closed: rules that cannot be read, rules while analyzer_api_rules is
// off, and rules on a target whose sessions the analyzer does not see are
// errors. Errors carry no rule content.
func (ws *workerServiceServer) applicableStoredAnalyzerRules(ctx context.Context, targetId, projectId string) ([]aianalyzer.PolicyRule, error) {
	const op = "handlers.(workerServiceServer).applicableStoredAnalyzerRules"
	if ws.storedAnalyzerRules == nil {
		return nil, nil
	}
	rules, err := ws.storedAnalyzerRules.ListForTarget(ctx, projectId, targetId)
	if err != nil {
		return nil, errors.New(ctx, errors.Internal, op, "stored analyzer rules could not be read")
	}
	if len(rules) == 0 {
		return nil, nil
	}
	if !ws.storedAnalyzerAllowed {
		return nil, errors.New(ctx, errors.InvalidParameter, op,
			"a stored analyzer rule names the target and analyzer_api_rules is off")
	}
	enforceable := ws.analyzerEnforceable
	if ws.analyzerEnforceableFn != nil {
		enforceable = ws.analyzerEnforceableFn
	}
	if !enforceable(ctx, targetId) {
		return nil, errors.New(ctx, errors.InvalidParameter, op,
			"a stored analyzer rule names a target that is not an ssh target with an injected credential")
	}
	return rules, nil
}

// addStoredAnalyzerRules returns sets with the stored rules of the target
// applied. The analyzer set then holds one rule for the target: the configured
// one, if any, combined with every stored one, so it is never weaker than
// either. It keeps the id of the configured rule, else that of the first stored
// rule, under which approvals are recorded. sets is not modified.
func (ws *workerServiceServer) addStoredAnalyzerRules(ctx context.Context, sets *services.SessionRuleSets, targetId, projectId string) (*services.SessionRuleSets, error) {
	const op = "handlers.(workerServiceServer).addStoredAnalyzerRules"
	stored, err := ws.applicableStoredAnalyzerRules(ctx, targetId, projectId)
	if err != nil {
		return nil, err
	}
	if len(stored) == 0 {
		return sets, nil
	}
	refused := func() (*services.SessionRuleSets, error) {
		// The cause is not wrapped: it can name rule content.
		return nil, errors.New(ctx, errors.Internal, op, "stored analyzer rules could not be compiled")
	}

	out := &services.SessionRuleSets{}
	id := stored[0].Id
	var rules []aianalyzer.PolicyRule
	for _, s := range sets.GetRuleSets() {
		if s.GetKind() != services.SessionRuleSet_KIND_ANALYZER {
			out.RuleSets = append(out.RuleSets, s)
			continue
		}
		configured, err := aianalyzer.DecodePolicy(s.GetCompiledSet())
		if err != nil || len(rules) > 0 {
			return refused()
		}
		rule, ok := configured.RuleForTarget(targetId)
		if !ok {
			return refused()
		}
		id = rule.Id
		rules = append(rules, rule)
	}
	policy, err := aianalyzer.Combine(id, targetId, append(rules, stored...))
	if err != nil {
		return refused()
	}
	compiled, err := policy.Encode()
	if err != nil || len(compiled) > maxAnalyzerSetBytes {
		return refused()
	}
	hash, err := policy.Hash()
	if err != nil {
		return refused()
	}
	out.RuleSets = append(out.RuleSets, &services.SessionRuleSet{
		Kind:        services.SessionRuleSet_KIND_ANALYZER,
		CompiledSet: compiled,
		SetHash:     hash,
	})
	return out, nil
}

// requireStoredAnalyzerRuleSupport refuses a connection that stored analyzer
// rules apply to from a worker that does not say it enforces rule sets and has
// a model for the analyzer.
func (ws *workerServiceServer) requireStoredAnalyzerRuleSupport(ctx context.Context, targetId, projectId string, ruleSets, analyzer bool) error {
	const op = "handlers.(workerServiceServer).requireStoredAnalyzerRuleSupport"
	stored, err := ws.applicableStoredAnalyzerRules(ctx, targetId, projectId)
	if err != nil {
		return err
	}
	if len(stored) > 0 && (!ruleSets || !analyzer) {
		return errors.New(ctx, errors.InvalidParameter, op, "the worker does not support the rule sets this target requires")
	}
	return nil
}
