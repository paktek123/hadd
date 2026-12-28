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
// refuses the whole set. Configuration does not call it: the stanza is refused
// until the worker enforces the analyzer (#1029).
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
