// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"fmt"
	"strings"

	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller/rulesource"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
)

const (
	ruleSetsActor  = "controller-config"
	ruleSetsCaller = event.Op("controller.loadRuleSets")
)

// ReloadRuleSets applies the masking_rules, guardrail_rules and analyzer_rules
// blocks of a reloaded configuration. A block that does not compile keeps the previous rule
// sets. Removing every block also keeps them: only a restart turns the last
// rule set off.
func (c *Controller) ReloadRuleSets(ctx context.Context, newConfig *config.Config) error {
	if newConfig == nil {
		return nil
	}
	return c.loadRuleSets(ctx, newConfig.RuleSets)
}

// loadRuleSets compiles rs and publishes it in the holder, once the audit event
// is written.
func (c *Controller) loadRuleSets(ctx context.Context, rs *config.RuleSetsConfig) error {
	const op = "controller.(Controller).loadRuleSets"
	if rs == nil {
		if !c.ruleSetsLoaded() {
			return nil
		}
		// An empty load is refused by the holder, which audits it.
		rs = &config.RuleSetsConfig{}
	}

	sources := map[services.SessionRuleSet_Kind][]byte{}
	selectors := map[services.SessionRuleSet_Kind]rulesource.RequiredFor{
		services.SessionRuleSet_KIND_MASKING:    {},
		services.SessionRuleSet_KIND_GUARDRAILS: {},
		services.SessionRuleSet_KIND_ANALYZER:   {},
	}
	var failed error
	if m := rs.Masking; m != nil {
		src, sel, err := rulesource.MaskingSource(m.Rules, m.RequiredFor)
		if err != nil {
			failed = fmt.Errorf("masking_rules: %w", err)
		}
		sources[services.SessionRuleSet_KIND_MASKING], selectors[services.SessionRuleSet_KIND_MASKING] = src, sel
	}
	if g := rs.Guardrails; g != nil {
		src, sel, err := rulesource.GuardrailSource(g.Rules, g.RequiredFor)
		if err != nil {
			failed = fmt.Errorf("guardrail_rules: %w", err)
		}
		sources[services.SessionRuleSet_KIND_GUARDRAILS], selectors[services.SessionRuleSet_KIND_GUARDRAILS] = src, sel
	}

	if len(rs.Analyzer) > 0 {
		src, sel, err := rulesource.AnalyzerSource(rs.Analyzer)
		if err != nil {
			failed = fmt.Errorf("analyzer_rules: %w", err)
		}
		sources[services.SessionRuleSet_KIND_ANALYZER], selectors[services.SessionRuleSet_KIND_ANALYZER] = src, sel
	}
	if failed != nil {
		// An empty load is refused, so nothing of a partly valid
		// configuration is published.
		sources = nil
	}

	unknown := 0
	for _, sel := range selectors {
		n, err := sel.UnknownCount(ctx, c.targetExists)
		if err != nil {
			return errors.Wrap(ctx, err, op)
		}
		unknown += n
	}

	var opts []rulesource.ReloadOption
	for kind, sel := range selectors {
		opts = append(opts, rulesource.WithRequiredFor(kind, sel))
	}
	emit := func(ctx context.Context, e rulesource.ReloadEvent) error {
		return writeFeatureAudit(ctx, ruleSetsCaller, ruleSetsRecord(e, unknown))
	}
	if err := c.ruleSetHolder.ReloadAudited(ctx, ruleSetsActor, sources, emit, opts...); err != nil {
		if failed != nil {
			return errors.Wrap(ctx, failed, op, errors.WithMsg("rule sets refused"))
		}
		return errors.Wrap(ctx, err, op, errors.WithMsg("rule sets refused"))
	}
	return nil
}

func (c *Controller) ruleSetsLoaded() bool {
	for _, kind := range []services.SessionRuleSet_Kind{services.SessionRuleSet_KIND_MASKING, services.SessionRuleSet_KIND_GUARDRAILS, services.SessionRuleSet_KIND_ANALYZER} {
		if _, err := c.ruleSetHolder.Get(kind); err == nil {
			return true
		}
	}
	return false
}

func (c *Controller) targetExists(ctx context.Context, id string) (bool, error) {
	repo, err := c.TargetRepoFn()
	if err != nil {
		return false, err
	}
	t, err := repo.LookupTarget(ctx, id)
	if errors.IsNotFoundError(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return t != nil, nil
}

// ruleSetsRecord is the audit record of a load: rule ids, set hashes and the
// scope of required_for, never a rule. It goes into the public operation field.
func ruleSetsRecord(e rulesource.ReloadEvent, unknownTargets int) string {
	b := &strings.Builder{}
	fmt.Fprintf(b, "session_rule_sets_load actor=%s loaded=%t", e.Actor, e.Loaded)
	for _, s := range e.Sets {
		fmt.Fprintf(b, " %s rules=%s hash=%s", s.Kind, strings.Join(s.RuleIds, ","), s.Hash)
	}
	for _, r := range e.Required {
		if r.AllTargets {
			fmt.Fprintf(b, " %s required_for=all-targets", r.Kind)
		} else {
			fmt.Fprintf(b, " %s required_for_targets=%d", r.Kind, r.TargetCount)
		}
	}
	fmt.Fprintf(b, " unknown_required_targets=%d", unknownTargets)
	return b.String()
}
