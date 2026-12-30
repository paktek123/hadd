// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package aianalyzer classifies the statements of a proxied session by risk
// and decides what to do with each. The controller delivers its rules to the
// worker, which applies them to ssh sessions.
package aianalyzer

import (
	"errors"
	"fmt"
	"strings"
)

// Level is the risk level a classifier gives a statement.
type Level string

// Risk levels, from least to most severe.
const (
	LevelLow    Level = "low"
	LevelMedium Level = "medium"
	LevelHigh   Level = "high"
)

var levels = []Level{LevelLow, LevelMedium, LevelHigh}

// Levels returns the risk levels, from least to most severe.
func Levels() []Level { return append([]Level(nil), levels...) }

// Action is what happens to a statement of a given risk level.
type Action string

// Actions.
const (
	// ActionAllow forwards the statement.
	ActionAllow Action = "allow"
	// ActionWarn forwards the statement and records the verdict.
	ActionWarn Action = "warn"
	// ActionBlock refuses the statement.
	ActionBlock Action = "block"
	// ActionRequireApproval refuses the statement until another user has
	// approved it. The user then runs it again.
	ActionRequireApproval Action = "require_approval"
)

// restricts reports whether the action can stop a statement. A failure to
// classify must never let such a statement through.
func (a Action) restricts() bool {
	return a == ActionBlock || a == ActionRequireApproval
}

func (a Action) valid() bool {
	switch a {
	case ActionAllow, ActionWarn, ActionBlock, ActionRequireApproval:
		return true
	}
	return false
}

// reviewRulePrefix marks the reviews of analyzer rules. The id of a configured
// or stored guardrail rule can not hold a colon, so an approval of one kind of
// rule never covers the other.
const reviewRulePrefix = "analyzer:"

// ReviewRuleId is the rule id under which the reviews of an analyzer rule are
// kept.
func ReviewRuleId(ruleId string) string { return reviewRulePrefix + ruleId }

// IsReviewRuleId reports whether the rule id of a review names an analyzer rule.
func IsReviewRuleId(id string) bool { return strings.HasPrefix(id, reviewRulePrefix) }

// ErrInvalidTable is returned by NewTable for a missing or unknown entry.
var ErrInvalidTable = errors.New("aianalyzer: invalid action table")

// Table maps every risk level to an action. The zero value blocks everything.
type Table struct {
	actions map[Level]Action
}

// NewTable returns a Table. Every level must be given an action: there is no
// default, so a level left out by mistake can not become "allow".
func NewTable(actions map[Level]Action) (Table, error) {
	t := Table{actions: make(map[Level]Action, len(levels))}
	for _, l := range levels {
		a, ok := actions[l]
		if !ok {
			return Table{}, fmt.Errorf("%w: no action for level %q", ErrInvalidTable, l)
		}
		if !a.valid() {
			return Table{}, fmt.Errorf("%w: unknown action for level %q", ErrInvalidTable, l)
		}
		t.actions[l] = a
	}
	if len(actions) != len(levels) {
		return Table{}, fmt.Errorf("%w: unknown risk level", ErrInvalidTable)
	}
	return t, nil
}

// Action returns the action for a level. A level the table does not know is
// blocked.
func (t Table) Action(l Level) Action {
	if a, ok := t.actions[l]; ok {
		return a
	}
	return ActionBlock
}

// NeedsApprovals reports whether any level holds statements for approval.
func (t Table) NeedsApprovals() bool {
	for _, a := range t.actions {
		if a == ActionRequireApproval {
			return true
		}
	}
	return false
}

// OnFailure returns the action for a statement that could not be classified:
// block if any level can stop a statement, because the statement may have
// been of that level; otherwise warn. The zero Table blocks.
func (t Table) OnFailure() Action {
	if len(t.actions) == 0 {
		return ActionBlock
	}
	for _, a := range t.actions {
		if a.restricts() {
			return ActionBlock
		}
	}
	return ActionWarn
}
