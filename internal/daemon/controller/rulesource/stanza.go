// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"errors"
	"slices"
	"strings"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/masking"
)

// ErrInvalidStanza is returned when a rule stanza can not be turned into a
// rule set. It is a fixed string: it never carries a rule name, pattern,
// replacement or message.
var ErrInvalidStanza = errors.New("rulesource: invalid rule stanza")

// StanzaSelectors says which sessions a rule applies to. Empty selectors match
// nothing: all targets must be asked for explicitly.
type StanzaSelectors struct {
	AllTargets   bool     `hcl:"all_targets"`
	TargetIds    []string `hcl:"target_ids"`
	ScopeIds     []string `hcl:"scope_ids"`
	RoleIds      []string `hcl:"role_ids"`
	PrincipalIds []string `hcl:"principal_ids"`
}

// MaskingStanza is one masking rule of the controller configuration.
type MaskingStanza struct {
	Id          string          `hcl:",key"`
	Description string          `hcl:"description"`
	Detector    string          `hcl:"detector"`
	Regex       string          `hcl:"regex"`
	Replacement string          `hcl:"replacement"`
	AppliesTo   StanzaSelectors `hcl:"applies_to"`
}

// GuardrailStanza is one guardrail rule of the controller configuration.
type GuardrailStanza struct {
	Id        string          `hcl:",key"`
	Match     string          `hcl:"match"`
	Pattern   string          `hcl:"pattern"`
	Action    string          `hcl:"action"`
	Message   string          `hcl:"message"`
	AppliesTo StanzaSelectors `hcl:"applies_to"`
}

// MaskingSource validates the masking rules and their required_for value and
// returns the source Holder.Reload takes, with the parsed selector. Any
// invalid rule refuses the whole set. Configuration does not call it: the
// stanzas are still refused until the feature is enforced end to end (#411).
func MaskingSource(stanzas []MaskingStanza, requiredFor any) ([]byte, RequiredFor, error) {
	sel, err := ParseRequiredFor(requiredFor, len(stanzas))
	if err != nil {
		return nil, RequiredFor{}, err
	}
	if len(stanzas) == 0 {
		return nil, RequiredFor{}, ErrInvalidStanza
	}
	rules := make([]masking.Rule, 0, len(stanzas))
	for _, s := range stanzas {
		rules = append(rules, masking.Rule{
			ID: s.Id,
			// A stanza has no separate name, so the id serves as both.
			Name:        s.Id,
			Description: s.Description,
			Detector:    masking.DetectorKind(s.Detector),
			Regex:       s.Regex,
			Replacement: s.Replacement,
			Enabled:     true,
			AppliesTo: masking.Selectors{
				AllTargets:   s.AppliesTo.AllTargets,
				TargetIDs:    s.AppliesTo.TargetIds,
				ScopeIDs:     s.AppliesTo.ScopeIds,
				RoleIDs:      s.AppliesTo.RoleIds,
				PrincipalIDs: s.AppliesTo.PrincipalIds,
			},
		})
	}
	// Compile only checks the rules it selects, so select every rule.
	all := append([]masking.Rule(nil), rules...)
	for i := range all {
		all[i].AppliesTo = masking.Selectors{AllTargets: true}
	}
	if _, err := masking.Compile(all, masking.SessionInfo{}, masking.Limits{}); err != nil {
		return nil, RequiredFor{}, ErrInvalidStanza
	}
	b, err := masking.EncodeRules(rules)
	if err != nil {
		return nil, RequiredFor{}, ErrInvalidStanza
	}
	return b, sel, nil
}

// GuardrailSource is MaskingSource for guardrail rules.
func GuardrailSource(stanzas []GuardrailStanza, requiredFor any) ([]byte, RequiredFor, error) {
	sel, err := ParseRequiredFor(requiredFor, len(stanzas))
	if err != nil {
		return nil, RequiredFor{}, err
	}
	if len(stanzas) == 0 {
		return nil, RequiredFor{}, ErrInvalidStanza
	}
	rules := make([]guardrails.Rule, 0, len(stanzas))
	for _, s := range stanzas {
		rules = append(rules, guardrails.Rule{
			ID:      s.Id,
			Name:    s.Id,
			Match:   guardrails.Match{Kind: guardrails.MatchKind(s.Match), Pattern: s.Pattern},
			Action:  guardrails.Action(s.Action),
			Message: s.Message,
			Enabled: true,
			Selectors: guardrails.Selectors{
				AllTargets:   s.AppliesTo.AllTargets,
				TargetIDs:    s.AppliesTo.TargetIds,
				ScopeIDs:     s.AppliesTo.ScopeIds,
				RoleIDs:      s.AppliesTo.RoleIds,
				PrincipalIDs: s.AppliesTo.PrincipalIds,
			},
		})
	}
	// There is no approval yet for a database statement, so a review rule that
	// names a database target is not accepted. One for all targets refuses the
	// database statements it matches.
	for _, r := range rules {
		if r.Action == guardrails.ActionRequireReview && slices.ContainsFunc(r.Selectors.TargetIDs, func(id string) bool {
			return strings.HasPrefix(id, globals.PostgresTargetPrefix+"_") || strings.HasPrefix(id, globals.MysqlTargetPrefix+"_") ||
				strings.HasPrefix(id, globals.MssqlTargetPrefix+"_") ||
				strings.HasPrefix(id, globals.RedisTargetPrefix+"_")
		}) {
			return nil, RequiredFor{}, ErrInvalidStanza
		}
	}
	all := append([]guardrails.Rule(nil), rules...)
	for i := range all {
		all[i].Selectors = guardrails.Selectors{AllTargets: true}
	}
	// Workers enforce require_review. One that cannot refuses the session.
	if _, err := guardrails.Compile(all, guardrails.SessionInfo{}, guardrails.Limits{ReviewsSupported: true}); err != nil {
		return nil, RequiredFor{}, ErrInvalidStanza
	}
	b, err := guardrails.EncodeRules(rules)
	if err != nil {
		return nil, RequiredFor{}, ErrInvalidStanza
	}
	return b, sel, nil
}
