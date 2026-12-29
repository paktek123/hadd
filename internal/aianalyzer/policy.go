// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aianalyzer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
)

// Limits of a policy.
const (
	MaxPolicyRules     = 1000
	MaxPolicyBytes     = 1 << 20
	MaxRuleTargets     = 1000
	MaxRuleTriggers    = 100
	MaxTriggerLength   = 64
	policyWireVersion  = 1
	policyIdMaxLength  = 128
	policyTargetMaxLen = 128
)

// Errors of the policy functions. They are fixed strings and never carry rule
// ids, triggers or target ids.
var (
	ErrInvalidPolicy     = errors.New("aianalyzer: invalid analyzer policy")
	ErrApprovalNotServed = errors.New("aianalyzer: the require_approval action is not yet supported")
)

// PolicyRule is the analyzer's configuration for a set of targets.
type PolicyRule struct {
	Id string `json:"id"`
	// Exactly one of AllTargets and TargetIds is set.
	AllTargets bool     `json:"all_targets,omitempty"`
	TargetIds  []string `json:"target_ids,omitempty"`
	// Exactly one of AllStatements and Triggers is set: what is sent to the
	// model leaves the deployment, so sending everything is asked for.
	AllStatements bool             `json:"all_statements,omitempty"`
	Triggers      []string         `json:"triggers,omitempty"`
	Actions       map[Level]Action `json:"actions"`
}

// Policy is a validated set of rules. A target is matched by at most one rule.
// The zero value matches no target.
type Policy struct {
	rules []PolicyRule
}

type wirePolicy struct {
	Version int          `json:"version"`
	Rules   []PolicyRule `json:"rules"`
}

// NewPolicy validates the rules and returns their canonical form. Any invalid
// rule refuses the whole set.
func NewPolicy(rules []PolicyRule) (Policy, error) {
	if len(rules) == 0 || len(rules) > MaxPolicyRules {
		return Policy{}, ErrInvalidPolicy
	}
	out := make([]PolicyRule, 0, len(rules))
	ids := make(map[string]struct{}, len(rules))
	targets := make(map[string]struct{})
	for _, r := range rules {
		if r.Id == "" || len(r.Id) > policyIdMaxLength {
			return Policy{}, ErrInvalidPolicy
		}
		if _, dup := ids[r.Id]; dup {
			return Policy{}, ErrInvalidPolicy
		}
		ids[r.Id] = struct{}{}

		if r.AllTargets == (len(r.TargetIds) > 0) || len(r.TargetIds) > MaxRuleTargets {
			return Policy{}, ErrInvalidPolicy
		}
		// A rule for all targets overlaps every other rule.
		if r.AllTargets && len(rules) > 1 {
			return Policy{}, ErrInvalidPolicy
		}
		r.TargetIds = slices.Clone(r.TargetIds)
		slices.Sort(r.TargetIds)
		r.TargetIds = slices.Compact(r.TargetIds)
		for _, id := range r.TargetIds {
			if id == "" || len(id) > policyTargetMaxLen {
				return Policy{}, ErrInvalidPolicy
			}
			if _, dup := targets[id]; dup {
				return Policy{}, ErrInvalidPolicy
			}
			targets[id] = struct{}{}
		}

		if r.AllStatements == (len(r.Triggers) > 0) || len(r.Triggers) > MaxRuleTriggers {
			return Policy{}, ErrInvalidPolicy
		}
		var triggers []string
		for _, k := range r.Triggers {
			if len(k) > MaxTriggerLength {
				return Policy{}, ErrInvalidPolicy
			}
			triggers = append(triggers, strings.ToLower(k))
		}
		if _, err := NewTrigger(triggers); err != nil {
			return Policy{}, ErrInvalidPolicy
		}
		slices.Sort(triggers)
		r.Triggers = slices.Compact(triggers)

		if _, err := NewTable(r.Actions); err != nil {
			return Policy{}, ErrInvalidPolicy
		}
		actions := make(map[Level]Action, len(r.Actions))
		for l, a := range r.Actions {
			// Nothing holds a statement for approval yet.
			if a == ActionRequireApproval {
				return Policy{}, ErrApprovalNotServed
			}
			actions[l] = a
		}
		r.Actions = actions
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b PolicyRule) int { return strings.Compare(a.Id, b.Id) })
	p := Policy{rules: out}
	if _, err := p.Encode(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// RuleIds returns the ids of the rules, in order.
func (p Policy) RuleIds() []string {
	ids := make([]string, 0, len(p.rules))
	for _, r := range p.rules {
		ids = append(ids, r.Id)
	}
	return ids
}

// Encode returns the canonical versioned JSON encoding of the policy. The
// output does not depend on the order the rules were given in.
func (p Policy) Encode() ([]byte, error) {
	if len(p.rules) == 0 {
		return nil, ErrInvalidPolicy
	}
	b, err := json.Marshal(wirePolicy{Version: policyWireVersion, Rules: p.rules})
	if err != nil || len(b) > MaxPolicyBytes {
		return nil, ErrInvalidPolicy
	}
	return b, nil
}

// Hash returns the hex SHA-256 of the canonical encoding.
func (p Policy) Hash() (string, error) {
	b, err := p.Encode()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// DecodePolicy parses an encoding produced by Policy.Encode. It is strict:
// unknown fields, an unknown version, trailing data, an oversized payload, a
// non canonical encoding and any invalid rule are errors.
func DecodePolicy(b []byte) (Policy, error) {
	if len(b) == 0 || len(b) > MaxPolicyBytes {
		return Policy{}, ErrInvalidPolicy
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var w wirePolicy
	if err := dec.Decode(&w); err != nil {
		return Policy{}, ErrInvalidPolicy
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Policy{}, ErrInvalidPolicy
	}
	if w.Version != policyWireVersion {
		return Policy{}, ErrInvalidPolicy
	}
	p, err := NewPolicy(w.Rules)
	if err != nil {
		return Policy{}, err
	}
	// Refuse duplicate JSON keys and any other form Encode would not write.
	canonical, err := p.Encode()
	if err != nil || !bytes.Equal(canonical, b) {
		return Policy{}, ErrInvalidPolicy
	}
	return p, nil
}

// RuleFor returns the id of the rule that matches targetId, or "".
func (p Policy) RuleFor(targetId string) string {
	if targetId == "" {
		return ""
	}
	for _, r := range p.rules {
		if r.AllTargets || slices.Contains(r.TargetIds, targetId) {
			return r.Id
		}
	}
	return ""
}

// ForTarget returns the trigger and action table of the rule that matches
// targetId. ok is false when no rule matches, which means the analyzer is not
// configured for the target. targetId must come from stored session state,
// never from a request.
func (p Policy) ForTarget(targetId string) (Trigger, Table, bool) {
	if targetId == "" {
		return Trigger{}, Table{}, false
	}
	for _, r := range p.rules {
		if !r.AllTargets && !slices.Contains(r.TargetIds, targetId) {
			continue
		}
		// Both were validated by NewPolicy.
		trigger, err := NewTrigger(r.Triggers)
		if err != nil {
			return Trigger{}, Table{}, true
		}
		table, err := NewTable(r.Actions)
		if err != nil {
			return Trigger{}, Table{}, true
		}
		return trigger, table, true
	}
	return Trigger{}, Table{}, false
}
