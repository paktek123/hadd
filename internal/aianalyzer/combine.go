// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aianalyzer

import (
	"slices"
	"strings"
)

// strictness orders the actions, so that combined rules keep the stricter one.
var strictness = map[Action]int{
	ActionAllow:           1,
	ActionWarn:            2,
	ActionRequireApproval: 3,
	ActionBlock:           4,
}

// RuleForTarget returns the rule that matches targetId.
func (p Policy) RuleForTarget(targetId string) (PolicyRule, bool) {
	id := p.RuleFor(targetId)
	for _, r := range p.rules {
		if id != "" && r.Id == id {
			r.TargetIds = slices.Clone(r.TargetIds)
			r.Triggers = slices.Clone(r.Triggers)
			actions := make(map[Level]Action, len(r.Actions))
			for l, a := range r.Actions {
				actions[l] = a
			}
			r.Actions = actions
			return r, true
		}
	}
	return PolicyRule{}, false
}

// Combine returns the policy of a session on targetId from every rule that
// applies to it: one rule, under id, with all their triggers and the strictest
// action of each level. It is never weaker than any of the rules. The targets
// of the given rules are not read: the caller selects them. A rule that is not
// valid, and more triggers together than a rule may have, are errors.
func Combine(id, targetId string, rules []PolicyRule) (Policy, error) {
	out := PolicyRule{Id: id, TargetIds: []string{targetId}, Actions: map[Level]Action{}}
	for _, r := range rules {
		// NewPolicy checks each rule by itself, so that merging can not hide
		// a rule that is not valid.
		r.AllTargets, r.TargetIds = false, []string{targetId}
		if _, err := NewPolicy([]PolicyRule{r}); err != nil {
			return Policy{}, ErrInvalidPolicy
		}
		out.AllStatements = out.AllStatements || r.AllStatements
		for _, t := range r.Triggers {
			out.Triggers = append(out.Triggers, strings.ToLower(t))
		}
		for level, action := range r.Actions {
			if strictness[action] > strictness[out.Actions[level]] {
				out.Actions[level] = action
			}
		}
	}
	if out.AllStatements {
		out.Triggers = nil
	}
	slices.Sort(out.Triggers)
	out.Triggers = slices.Compact(out.Triggers)
	return NewPolicy([]PolicyRule{out})
}
