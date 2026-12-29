// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
	"github.com/paktek123/hadd/internal/daemon/controller/rulesource"
	"github.com/paktek123/hadd/internal/guardrails"
)

// RuleSetsConfig holds the masking_rules, guardrail_rules and analyzer_rules
// blocks. The
// controller compiles the rules; parsing only checks their shape.
type RuleSetsConfig struct {
	Masking    *MaskingRules
	Guardrails *GuardrailRules
	// Analyzer is the analyzer_rules blocks. The targets they name require the
	// analyzer.
	Analyzer []rulesource.AnalyzerStanza
}

// MaskingRules is the masking_rules block.
type MaskingRules struct {
	RequiredFor any
	Rules       []rulesource.MaskingStanza
}

// GuardrailRules is the guardrail_rules block.
type GuardrailRules struct {
	RequiredFor any
	Rules       []rulesource.GuardrailStanza
}

var ruleIdRegex = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// parseRuleSets reads the masking_rules and guardrail_rules blocks. HCL ignores
// what it does not know, so a misspelled key would leave a rule that protects
// nothing: every key is checked. Errors carry key names and positions of rules
// only, never a pattern, a replacement or a message.
func parseRuleSets(list *ast.ObjectList) (*RuleSetsConfig, error) {
	out := &RuleSetsConfig{}

	requiredFor, rules, err := parseRuleBlock(list, "masking_rules",
		[]string{"description", "detector", "regex", "replacement", "applies_to"})
	if err != nil {
		return nil, err
	}
	if rules != nil {
		out.Masking = &MaskingRules{RequiredFor: requiredFor}
		for _, r := range rules {
			var decoded []rulesource.MaskingStanza
			if err := hcl.DecodeObject(&decoded, r.value); err != nil || len(decoded) != 1 {
				return nil, fmt.Errorf("masking_rules: rule %d has a value of the wrong type", r.index)
			}
			s := decoded[0]
			if err := checkRuleSelectors(s.AppliesTo); err != nil {
				return nil, fmt.Errorf("masking_rules: rule %d: %w", r.index, err)
			}
			if err := checkRequired(requiredFor, len(rules), s.AppliesTo); err != nil {
				return nil, fmt.Errorf("masking_rules: rule %d: %w", r.index, err)
			}
			out.Masking.Rules = append(out.Masking.Rules, s)
		}
	}

	requiredFor, rules, err = parseRuleBlock(list, "guardrail_rules",
		[]string{"match", "pattern", "action", "message", "applies_to"})
	if err != nil {
		return nil, err
	}
	if rules != nil {
		out.Guardrails = &GuardrailRules{RequiredFor: requiredFor}
		for _, r := range rules {
			var decoded []rulesource.GuardrailStanza
			if err := hcl.DecodeObject(&decoded, r.value); err != nil || len(decoded) != 1 {
				return nil, fmt.Errorf("guardrail_rules: rule %d has a value of the wrong type", r.index)
			}
			s := decoded[0]
			if err := checkRuleSelectors(s.AppliesTo); err != nil {
				return nil, fmt.Errorf("guardrail_rules: rule %d: %w", r.index, err)
			}
			// Nothing can approve a command that waits for a review.
			if s.Action == string(guardrails.ActionRequireReview) {
				return nil, fmt.Errorf("guardrail_rules: rule %d: require_review is not yet supported", r.index)
			}
			if err := checkRequired(requiredFor, len(rules), s.AppliesTo); err != nil {
				return nil, fmt.Errorf("guardrail_rules: rule %d: %w", r.index, err)
			}
			out.Guardrails.Rules = append(out.Guardrails.Rules, s)
		}
	}

	out.Analyzer, err = parseAnalyzerRules(list)
	if err != nil {
		return nil, err
	}

	if out.Masking == nil && out.Guardrails == nil && out.Analyzer == nil {
		return nil, nil
	}
	return out, nil
}

type ruleNode struct {
	index int
	// value is the rule block with its label, which decoding takes as the id.
	value *ast.ObjectList
}

// parseRuleBlock returns the required_for value and the rule blocks of the
// block named name, or no rules when the block is absent.
func parseRuleBlock(list *ast.ObjectList, name string, ruleKeys []string) (any, []ruleNode, error) {
	items := list.Filter(name).Items
	if len(items) == 0 {
		return nil, nil, nil
	}
	if len(items) > 1 || len(items[0].Keys) != 0 {
		return nil, nil, fmt.Errorf("%s: expected one block without a label", name)
	}
	block, ok := items[0].Val.(*ast.ObjectType)
	if !ok {
		return nil, nil, fmt.Errorf("%s: expected a block", name)
	}
	if err := checkKeys(block.List, []string{"required_for", "rule"}, "rule"); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", name, err)
	}

	var requiredFor any
	found := block.List.Filter("required_for").Items
	if len(found) == 1 {
		if err := hcl.DecodeObject(&requiredFor, found[0].Val); err != nil {
			return nil, nil, fmt.Errorf("%s: invalid required_for", name)
		}
	}
	// Without it no worker is given the rules, so they would protect nothing.
	if requiredFor == nil {
		return nil, nil, fmt.Errorf(`%s: required_for must be set, to "all-targets" or a list of target ids`, name)
	}

	var rules []ruleNode
	seen := map[string]bool{}
	for i, item := range block.List.Filter("rule").Items {
		n := i + 1
		var id string
		if len(item.Keys) == 1 {
			id, _ = item.Keys[0].Token.Value().(string)
		}
		if !ruleIdRegex.MatchString(id) || seen[id] {
			return nil, nil, fmt.Errorf("%s: rule %d needs a unique label of letters, digits, '_', '.' or '-' (64 at most)", name, n)
		}
		seen[id] = true
		body, ok := item.Val.(*ast.ObjectType)
		if !ok {
			return nil, nil, fmt.Errorf("%s: rule %d: expected a block", name, n)
		}
		if err := checkKeys(body.List, ruleKeys); err != nil {
			return nil, nil, fmt.Errorf("%s: rule %d: %w", name, n, err)
		}
		for _, a := range body.List.Filter("applies_to").Items {
			sel, ok := a.Val.(*ast.ObjectType)
			if !ok {
				return nil, nil, fmt.Errorf("%s: rule %d: applies_to must be a block", name, n)
			}
			if err := checkKeys(sel.List, []string{"all_targets", "target_ids", "scope_ids", "role_ids", "principal_ids"}); err != nil {
				return nil, nil, fmt.Errorf("%s: rule %d: applies_to: %w", name, n, err)
			}
		}
		rules = append(rules, ruleNode{index: n, value: &ast.ObjectList{Items: []*ast.ObjectItem{item}}})
	}
	if len(rules) == 0 {
		return nil, nil, fmt.Errorf("%s: at least one rule is required", name)
	}
	return requiredFor, rules, nil
}

// checkKeys refuses a key that is not allowed, and a key given twice unless it
// is named in repeatable.
func checkKeys(list *ast.ObjectList, allowed []string, repeatable ...string) error {
	seen := map[string]bool{}
	for _, item := range list.Items {
		if len(item.Keys) == 0 {
			return errors.New("unexpected value")
		}
		key, _ := item.Keys[0].Token.Value().(string)
		if !slices.Contains(allowed, key) {
			return fmt.Errorf("unknown key %q", key)
		}
		if seen[key] && !slices.Contains(repeatable, key) {
			return fmt.Errorf("key %q is given more than once", key)
		}
		seen[key] = true
	}
	return nil
}

// checkRuleSelectors refuses selectors that would leave a rule applied to no
// session. A worker knows only the target of a session, so the other selectors
// are not supported.
func checkRuleSelectors(s rulesource.StanzaSelectors) error {
	if len(s.ScopeIds) > 0 || len(s.RoleIds) > 0 || len(s.PrincipalIds) > 0 {
		return errors.New("applies_to: scope_ids, role_ids and principal_ids are not yet supported")
	}
	if !s.AllTargets && len(s.TargetIds) == 0 {
		return errors.New("applies_to must set all_targets or target_ids")
	}
	return nil
}

// checkRequired refuses a rule that applies to a target required_for does not
// name: workers are given no rules for such a target, so it would not be
// enforced there. An invalid required_for is refused when the rules are loaded.
func checkRequired(requiredFor any, ruleCount int, s rulesource.StanzaSelectors) error {
	if requiredFor == "all-targets" {
		return nil
	}
	sel, err := rulesource.ParseRequiredFor(requiredFor, ruleCount)
	if err != nil {
		return nil
	}
	if s.AllTargets {
		return errors.New(`applies_to: all_targets needs required_for = "all-targets"`)
	}
	for _, id := range s.TargetIds {
		if !sel.Matches(id) {
			return errors.New("applies_to: target_ids names a target that is not in required_for")
		}
	}
	return nil
}
