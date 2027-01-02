// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"fmt"

	"github.com/paktek123/hadd/internal/credential"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/guardrailrules"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/guardrails/ruledb"
)

// guardrailTargets looks up the targets that guardrail rules name.
type guardrailTargets struct{ c *Controller }

// Lookup implements guardrailrules.Targets.
func (g guardrailTargets) Lookup(ctx context.Context, id string) (guardrailrules.Target, error) {
	var out guardrailrules.Target
	repo, err := g.c.TargetRepoFn()
	if err != nil {
		return out, err
	}
	t, err := repo.LookupTarget(ctx, id)
	if errors.IsNotFoundError(err) || (err == nil && t == nil) {
		return out, guardrailrules.ErrNoTarget
	}
	if err != nil {
		return out, err
	}
	iamRepo, err := g.c.IamRepoFn()
	if err != nil {
		return out, err
	}
	project, err := iamRepo.LookupScope(ctx, t.GetProjectId())
	if err != nil || project == nil {
		return out, fmt.Errorf("controller: the project of a target could not be read")
	}
	out = guardrailrules.Target{Id: t.GetPublicId(), ProjectId: t.GetProjectId(), OrgId: project.GetParentId()}
	switch t.GetType() {
	case "postgres", "mysql", "mssql":
		out.Database = true
	case "ssh":
		for _, s := range t.GetCredentialSources() {
			if s.CredentialPurpose() == credential.InjectedApplicationPurpose {
				out.InjectedSsh = true
			}
		}
	}
	return out, nil
}

// guardrailRuleRecord is the audit record of a rule change: ids and versions,
// never a pattern or a message.
func guardrailRuleRecord(c guardrails.RuleChange) string {
	return fmt.Sprintf("guardrail_rule.%s rule_id=%s scope_id=%s principal_id=%s before_version=%d after_version=%d",
		c.Verb, c.RuleID, c.ScopeID, c.ActorID, c.BeforeVersion, c.AfterVersion)
}

// buildGuardrailRuleServer returns nil, leaving the API unregistered, when it
// cannot be built.
func buildGuardrailRuleServer(ctx context.Context, c *Controller) *guardrailrules.Service {
	const op = "controller.buildGuardrailRuleServer"
	rw := db.New(c.conf.Database)
	store, err := ruledb.New(ctx, rw, rw)
	if err == nil {
		var s *guardrailrules.Service
		s, err = guardrailrules.New(guardrailrules.Config{
			Store:   store,
			Targets: guardrailTargets{c},
			Callers: guardrailrules.VerifiedCallers{},
			Audit: func(ctx context.Context, ch guardrails.RuleChange) error {
				return writeFeatureAudit(ctx, "controller.guardrailRuleAudit", guardrailRuleRecord(ch))
			},
			NewId: func(ctx context.Context) (string, error) {
				return db.NewPublicId(ctx, "grr")
			},
		})
		if err == nil {
			return s
		}
	}
	event.WriteSysEvent(ctx, op, "guardrail rule API not registered", "reason", "service could not be built")
	return nil
}
