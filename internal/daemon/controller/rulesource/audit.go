// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"context"
	"errors"
	"slices"

	"github.com/paktek123/hadd/internal/aianalyzer"

	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/masking"
)

// ErrAudit is returned when a reload could not be audited. The previous
// snapshot is kept.
var ErrAudit = errors.New("rulesource: reload could not be audited, previous snapshot kept")

// SetSummary describes one loaded set for an audit event. It holds no rule
// name, description, pattern or replacement text.
type SetSummary struct {
	Kind    services.SessionRuleSet_Kind
	RuleIds []string
	Hash    string
}

// RequiredSummary describes one required_for selector for an audit event. It
// holds the scope and the number of listed targets, never the target ids.
type RequiredSummary struct {
	Kind        services.SessionRuleSet_Kind
	AllTargets  bool
	TargetCount int
}

// ReloadEvent is the audit event of one load or reload.
type ReloadEvent struct {
	Actor  string
	Loaded bool // false when the reload was refused
	Sets   []SetSummary
	// Required lists the selectors of the new snapshot that match at least one
	// target.
	Required []RequiredSummary
}

// ReloadAudited is Reload with an audit event. A new snapshot is published only
// after emit has accepted the event (fail closed). A refused reload is also
// emitted, with no sets. Rule ids are read from the compiled wire encoding, so
// the holder must use WireCompiler. Reloads are serialized, so emit must not
// reload the same holder. Nothing calls it yet.
func (h *Holder) ReloadAudited(ctx context.Context, actor string, sources map[services.SessionRuleSet_Kind][]byte, emit func(context.Context, ReloadEvent) error, opts ...ReloadOption) error {
	if emit == nil || actor == "" {
		return ErrAudit
	}
	h.reloadMu.Lock()
	defer h.reloadMu.Unlock()
	refuse := func() error {
		if emit(ctx, ReloadEvent{Actor: actor}) != nil {
			return ErrAudit
		}
		return ErrReloadRefused
	}
	next, err := h.build(sources, opts...)
	if err != nil {
		return refuse()
	}
	ev := ReloadEvent{Actor: actor, Loaded: true}
	for kind, set := range next.sets {
		ids, err := ruleIds(kind, set.Compiled)
		if err != nil {
			return refuse()
		}
		ev.Sets = append(ev.Sets, SetSummary{Kind: kind, RuleIds: ids, Hash: set.Hash})
	}
	slices.SortFunc(ev.Sets, func(a, b SetSummary) int { return int(a.Kind) - int(b.Kind) })
	for kind, sel := range next.required {
		if sel.all || len(sel.ids) > 0 {
			ev.Required = append(ev.Required, RequiredSummary{Kind: kind, AllTargets: sel.all, TargetCount: len(sel.ids)})
		}
	}
	slices.SortFunc(ev.Required, func(a, b RequiredSummary) int { return int(a.Kind) - int(b.Kind) })
	if emit(ctx, ev) != nil {
		return ErrAudit
	}
	h.publish(next)
	return nil
}

func ruleIds(kind services.SessionRuleSet_Kind, compiled []byte) ([]string, error) {
	var ids []string
	switch kind {
	case services.SessionRuleSet_KIND_MASKING:
		rules, err := masking.DecodeRules(compiled, masking.Limits{})
		if err != nil {
			return nil, ErrInvalidSource
		}
		for _, r := range rules {
			ids = append(ids, r.ID)
		}
	case services.SessionRuleSet_KIND_GUARDRAILS:
		rules, err := guardrails.DecodeRules(compiled, guardrails.Limits{})
		if err != nil {
			return nil, ErrInvalidSource
		}
		for _, r := range rules {
			ids = append(ids, r.ID)
		}
	case services.SessionRuleSet_KIND_ANALYZER:
		policy, err := aianalyzer.DecodePolicy(compiled)
		if err != nil {
			return nil, ErrInvalidSource
		}
		ids = policy.RuleIds()
	default:
		return nil, ErrInvalidSource
	}
	return ids, nil
}
