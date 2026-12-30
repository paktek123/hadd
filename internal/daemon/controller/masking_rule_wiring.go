// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"fmt"

	"github.com/paktek123/hadd/internal/credential"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/maskingrules"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/masking"
	"github.com/paktek123/hadd/internal/masking/ruledb"
)

// maskingTargets looks up the targets that masking rules name.
type maskingTargets struct{ c *Controller }

// Lookup implements maskingrules.Targets.
func (g maskingTargets) Lookup(ctx context.Context, id string) (maskingrules.Target, error) {
	var out maskingrules.Target
	repo, err := g.c.TargetRepoFn()
	if err != nil {
		return out, err
	}
	t, err := repo.LookupTarget(ctx, id)
	if errors.IsNotFoundError(err) || (err == nil && t == nil) {
		return out, maskingrules.ErrNoTarget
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
	out = maskingrules.Target{Id: t.GetPublicId(), ProjectId: t.GetProjectId(), OrgId: project.GetParentId()}
	switch t.GetType() {
	case "http", "postgres", "mysql":
		out.Masked = true
	case "ssh":
		for _, s := range t.GetCredentialSources() {
			if s.CredentialPurpose() == credential.InjectedApplicationPurpose {
				out.Masked = true
			}
		}
	}
	return out, nil
}

// maskingRuleRecord is the audit record of a rule change: ids and versions,
// never a pattern or a replacement.
func maskingRuleRecord(c masking.RuleChange) string {
	return fmt.Sprintf("masking_rule.%s rule_id=%s scope_id=%s principal_id=%s before_version=%d after_version=%d",
		c.Verb, c.RuleID, c.ScopeID, c.ActorID, c.BeforeVersion, c.AfterVersion)
}

// buildMaskingRuleServer returns nil, leaving the API unregistered, when it
// cannot be built.
func buildMaskingRuleServer(ctx context.Context, c *Controller) *maskingrules.Service {
	const op = "controller.buildMaskingRuleServer"
	rw := db.New(c.conf.Database)
	store, err := ruledb.New(ctx, rw, rw)
	if err == nil {
		var s *maskingrules.Service
		s, err = maskingrules.New(maskingrules.Config{
			Store:   store,
			Targets: maskingTargets{c},
			Callers: maskingrules.VerifiedCallers{},
			Audit: func(ctx context.Context, ch masking.RuleChange) error {
				return writeFeatureAudit(ctx, "controller.maskingRuleAudit", maskingRuleRecord(ch))
			},
			NewId: func(ctx context.Context) (string, error) {
				return db.NewPublicId(ctx, "mkr")
			},
		})
		if err == nil {
			return s
		}
	}
	event.WriteSysEvent(ctx, op, "masking rule API not registered", "reason", "service could not be built")
	return nil
}
