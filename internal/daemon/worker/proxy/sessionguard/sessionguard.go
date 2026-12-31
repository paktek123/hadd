// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package sessionguard applies the guardrail rules of a database session
// (docs/rfc/database-guardrails.md). It fails closed, and its errors and events
// carry no statement text and no rule pattern.
package sessionguard

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rulesets"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
)

// defaultRefusal is what a client is told when the rule has no message.
const defaultRefusal = "the statement was blocked by a guardrail rule"

var errRefused = errors.New("the session guardrail rules were refused")

var (
	emitterMu sync.RWMutex
	emitter   guardrails.Emitter
)

// InstallEmitter installs the emitter of the counts-only guardrail audit
// events. Without one, sessions with guardrail rules are refused.
func InstallEmitter(em guardrails.Emitter) {
	emitterMu.Lock()
	defer emitterMu.Unlock()
	emitter = em
}

func installedEmitter() guardrails.Emitter {
	emitterMu.RLock()
	defer emitterMu.RUnlock()
	return emitter
}

// Guard is the guardrails of one session.
type Guard struct {
	compiled    *guardrails.Compiled
	messages    map[string]string
	emitter     guardrails.Emitter
	principalId string
}

// FromRuleSet builds the guardrails of a session from the delivered guardrail
// rule set. It refuses a set it can not verify, a rule it can not decide on, a
// set in which no rule applies, and a session that can not be audited.
func FromRuleSet(ctx context.Context, set *services.SessionRuleSet, targetId, principalId string) (*Guard, error) {
	var rules []guardrails.Rule
	decode := func(kind services.SessionRuleSet_Kind, compiled []byte) (string, error) {
		if kind != services.SessionRuleSet_KIND_GUARDRAILS {
			return "", errRefused
		}
		r, err := guardrails.DecodeRules(compiled, guardrails.Limits{})
		if err != nil {
			return "", errRefused
		}
		rules = r
		return guardrails.HashRules(r), nil
	}
	required := map[services.SessionRuleSet_Kind]bool{services.SessionRuleSet_KIND_GUARDRAILS: true}
	in := &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{set}}
	if _, err := rulesets.Verify(ctx, in, required, decode); err != nil {
		return nil, errRefused
	}
	principals := []string{principalId}
	facts := rulesets.SessionFacts{TargetID: targetId, PrincipalIDs: principals}
	messages := map[string]string{}
	for _, r := range rules {
		sel := r.Selectors
		if r.Enabled && rulesets.SelectorsUndecidable(sel.AllTargets, sel.TargetIDs, sel.ScopeIDs, sel.RoleIDs, sel.PrincipalIDs, facts) {
			return nil, errRefused
		}
		messages[r.ID] = r.Message
	}
	// A require_review rule is compiled so that it is enforced: its statements
	// are refused, as there is no approval for database statements yet.
	compiled, err := guardrails.Compile(rules, guardrails.SessionInfo{TargetID: targetId, PrincipalIDs: principals}, guardrails.Limits{ReviewsSupported: true})
	if err != nil || compiled == nil || compiled.Len() == 0 {
		return nil, errRefused
	}
	em := installedEmitter()
	if em == nil || principalId == "" {
		return nil, errors.New("guardrails can not be audited")
	}
	return &Guard{compiled: compiled, messages: messages, emitter: em, principalId: principalId}, nil
}

// Check reports whether statement may run, and when not, what to tell the
// client and which rule decided, if one did. Every failure blocks. No result
// holds the statement.
func (g *Guard) Check(ctx context.Context, sessionId string, statement []byte) (refusal, ruleId string, blocked bool) {
	d := g.compiled.EvaluateStatement(statement)
	if d.Verdict == guardrails.VerdictAllow {
		return "", "", false
	}
	// The statement is blocked whether or not the event can be written.
	if e, err := guardrails.NewBlockedEvent(sessionId, g.principalId, d.RuleID, d.RuleSetHash, 1, time.Now()); err == nil {
		_ = g.emitter.Emit(context.WithoutCancel(ctx), e)
	}
	if m := g.messages[d.RuleID]; m != "" {
		return m, d.RuleID, true
	}
	return defaultRefusal, d.RuleID, true
}

// Uninspected records that the execution of a statement whose text was not
// inspected was refused. No rule decided it.
func (g *Guard) Uninspected(ctx context.Context, sessionId string) {
	if e, err := guardrails.NewBlockedEvent(sessionId, g.principalId, "", g.compiled.RuleSetHash(), 1, time.Now()); err == nil {
		_ = g.emitter.Emit(context.WithoutCancel(ctx), e)
	}
}

// Terminated records that the session ended after count blocked statements.
func (g *Guard) Terminated(ctx context.Context, sessionId string, count int) {
	if e, err := guardrails.NewSessionTerminatedEvent(sessionId, g.principalId, g.compiled.RuleSetHash(), count, time.Now()); err == nil {
		_ = g.emitter.Emit(context.WithoutCancel(ctx), e)
	}
}
