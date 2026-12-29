// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import "github.com/paktek123/hadd/internal/aianalyzer"

// AnalyzerStanza is one analyzer_rules block of the controller configuration.
type AnalyzerStanza struct {
	Id            string   `hcl:",key"`
	AllTargets    bool     `hcl:"all_targets"`
	TargetIds     []string `hcl:"target_ids"`
	AllStatements bool     `hcl:"all_statements"`
	Triggers      []string `hcl:"triggers"`
	Low           string   `hcl:"low"`
	Medium        string   `hcl:"medium"`
	High          string   `hcl:"high"`
}

// AnalyzerPolicy validates the analyzer_rules blocks. Any invalid block
// refuses the whole set.
func AnalyzerPolicy(stanzas []AnalyzerStanza) (aianalyzer.Policy, error) {
	rules := make([]aianalyzer.PolicyRule, 0, len(stanzas))
	for _, s := range stanzas {
		for _, id := range s.TargetIds {
			if !wellFormedTargetId(id) {
				return aianalyzer.Policy{}, ErrInvalidStanza
			}
		}
		actions := make(map[aianalyzer.Level]aianalyzer.Action, 3)
		for level, action := range map[aianalyzer.Level]string{
			aianalyzer.LevelLow:    s.Low,
			aianalyzer.LevelMedium: s.Medium,
			aianalyzer.LevelHigh:   s.High,
		} {
			if action != "" {
				actions[level] = aianalyzer.Action(action)
			}
		}
		rules = append(rules, aianalyzer.PolicyRule{
			Id:            s.Id,
			AllTargets:    s.AllTargets,
			TargetIds:     s.TargetIds,
			AllStatements: s.AllStatements,
			Triggers:      s.Triggers,
			Actions:       actions,
		})
	}
	return aianalyzer.NewPolicy(rules)
}

// maxAnalyzerSetBytes is the largest rule set a worker accepts
// (rulesets.MaxSetBytes).
const maxAnalyzerSetBytes = 64 * 1024

// AnalyzerSource validates the analyzer_rules blocks and returns the source
// Holder.Reload takes, with the targets that require the analyzer: exactly
// those the rules name.
func AnalyzerSource(stanzas []AnalyzerStanza) ([]byte, RequiredFor, error) {
	policy, err := AnalyzerPolicy(stanzas)
	if err != nil {
		return nil, RequiredFor{}, err
	}
	var all bool
	var ids []string
	for _, s := range stanzas {
		all = all || s.AllTargets
		ids = append(ids, s.TargetIds...)
	}
	var required any = ids
	if all {
		required = "all-targets"
	}
	sel, err := ParseRequiredFor(required, len(stanzas))
	if err != nil {
		return nil, RequiredFor{}, err
	}
	b, err := policy.Encode()
	if err != nil || len(b) > maxAnalyzerSetBytes {
		return nil, RequiredFor{}, ErrInvalidStanza
	}
	return b, sel, nil
}
