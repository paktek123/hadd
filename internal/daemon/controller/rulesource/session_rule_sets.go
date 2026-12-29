// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"errors"

	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
)

// ErrInvalidRequirement is returned by SessionRuleSets when the required kinds
// contain an unknown or duplicate kind. It carries no rule data.
var ErrInvalidRequirement = errors.New("rulesource: invalid required rule set kinds")

// SessionRuleSets builds the SessionRuleSets payload for one session from the
// current snapshot. required is derived by the caller from the target's own
// masking and guardrails requirements, never from the request. It fails closed:
//
//   - an empty required list returns an empty (non-nil) payload,
//   - an unknown or duplicate kind returns ErrInvalidRequirement,
//   - a required kind with no loaded set returns ErrNoSnapshot, and no partial
//     payload is returned.
//
// The returned payload holds copies of the compiled bytes. Errors never carry
// compiled bytes, hashes or rule sources. LookupSession
// calls it through View for the kinds whose selector matches the target.
func (h *Holder) SessionRuleSets(required []services.SessionRuleSet_Kind) (*services.SessionRuleSets, error) {
	return h.current().sessionRuleSets(required)
}

// ReloadOption sets part of a snapshot that is published with its rule sets.
type ReloadOption func(*snapshot) error

// WithRequiredFor sets the targets that require the rule set of kind. A reload
// without it keeps the selector of the previous snapshot; pass an empty
// RequiredFor to remove one. A kind that never had a selector is required by no
// target. An unknown kind refuses the reload. No configuration passes it yet.
func WithRequiredFor(kind services.SessionRuleSet_Kind, sel RequiredFor) ReloadOption {
	return func(s *snapshot) error {
		if !knownKind(kind) {
			return ErrReloadRefused
		}
		if s.required == nil {
			s.required = make(map[services.SessionRuleSet_Kind]RequiredFor)
		}
		s.required[kind] = sel
		return nil
	}
}

func knownKind(kind services.SessionRuleSet_Kind) bool {
	switch kind {
	case services.SessionRuleSet_KIND_MASKING, services.SessionRuleSet_KIND_GUARDRAILS, services.SessionRuleSet_KIND_ANALYZER:
		return true
	}
	return false
}

// View is one immutable snapshot, so that a session's requirement and its rule
// sets cannot come from different reloads.
type View struct{ s *snapshot }

// View returns the current snapshot.
func (h *Holder) View() View { return View{s: h.current()} }

// RequiredKinds returns the kinds whose selector matches targetId, masking
// first. targetId must come from stored session state, never from a request.
func (v View) RequiredKinds(targetId string) []services.SessionRuleSet_Kind {
	if v.s == nil {
		return nil
	}
	var out []services.SessionRuleSet_Kind
	for _, kind := range []services.SessionRuleSet_Kind{services.SessionRuleSet_KIND_MASKING, services.SessionRuleSet_KIND_GUARDRAILS, services.SessionRuleSet_KIND_ANALYZER} {
		if sel, ok := v.s.required[kind]; ok && sel.Matches(targetId) {
			out = append(out, kind)
		}
	}
	return out
}

// SessionRuleSets is Holder.SessionRuleSets on this snapshot.
func (v View) SessionRuleSets(required []services.SessionRuleSet_Kind) (*services.SessionRuleSets, error) {
	return v.s.sessionRuleSets(required)
}

func (s *snapshot) sessionRuleSets(required []services.SessionRuleSet_Kind) (*services.SessionRuleSets, error) {
	out := &services.SessionRuleSets{}
	seen := make(map[services.SessionRuleSet_Kind]bool, len(required))
	for _, kind := range required {
		if !knownKind(kind) {
			return nil, ErrInvalidRequirement
		}
		if seen[kind] {
			return nil, ErrInvalidRequirement
		}
		seen[kind] = true
	}
	for _, kind := range required {
		set, err := s.get(kind)
		if err != nil {
			return nil, err
		}
		out.RuleSets = append(out.RuleSets, &services.SessionRuleSet{
			Kind:        kind,
			CompiledSet: append([]byte(nil), set.Compiled...),
			SetHash:     set.Hash,
		})
	}
	return out, nil
}
