// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package sessionguard applies the guardrail rules of a database session
// (docs/rfc/database-guardrails.md). It fails closed, and its errors and events
// carry no statement text and no rule pattern.
package sessionguard

import (
	"bytes"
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

// ReviewChecker asks whether a statement that a require_review rule matched
// may run. approved is true only when an approval covering this exact
// statement was used up by this call.
type ReviewChecker interface {
	CheckReview(ctx context.Context, sessionId, ruleId string, statement []byte) (approved bool, err error)
}

// reviewCheckTimeout bounds how long a statement waits for the review check.
const reviewCheckTimeout = 10 * time.Second

var reviewChecker ReviewChecker

// InstallReviewChecker installs what is asked about statements under a
// require_review rule. Without one such statements are refused and the session
// ends.
func InstallReviewChecker(c ReviewChecker) {
	emitterMu.Lock()
	defer emitterMu.Unlock()
	reviewChecker = c
}

func installedReviewChecker() ReviewChecker {
	emitterMu.RLock()
	defer emitterMu.RUnlock()
	return reviewChecker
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
	// A require_review rule is compiled so that it is enforced, whether or not
	// its approval can be asked for: Check refuses what is not approved.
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

// Refusals of statements under a require_review rule. They hold no statement.
const (
	unreviewable  = "the statement needs a review and cannot be approved in this form: send it as one plain query without parameters or prepared statements, of at most 8 KiB"
	reviewPending = "the statement needs a review: once another user approves it, run exactly the same statement again"
	reviewFailed  = "the statement needs a review that could not be checked; the session ends"
)

// Result is what Check decided about a statement.
type Result struct {
	// Blocked statements must not be sent.
	Blocked bool
	// Refusal is what the client is told about a blocked statement.
	Refusal string
	// RuleId is the deciding rule, if one did.
	RuleId string
	// Review is true for a statement that only waits for an approval. It does
	// not count towards the limit of blocked statements.
	Review bool
	// EndSession is true when the review could not be checked or recorded.
	EndSession bool
}

// Check reports whether statement may run. Every failure blocks. No result
// holds the statement. approvable is false for a statement that an approval of
// its text cannot cover, such as one with parameters.
func (g *Guard) Check(ctx context.Context, sessionId string, statement []byte, approvable bool) Result {
	d := g.compiled.EvaluateStatement(statement)
	switch d.Verdict {
	case guardrails.VerdictAllow:
		return Result{}
	case guardrails.VerdictReview:
		if approvable && len(statement) <= guardrails.MaxCommandLen {
			return g.review(ctx, sessionId, statement, d)
		}
	}
	// The statement is blocked whether or not the event can be written.
	ruleId := d.RuleID
	if d.Verdict == guardrails.VerdictReview {
		// A blocked event with a rule id says that the rule denied.
		ruleId = ""
	}
	if e, err := guardrails.NewBlockedEvent(sessionId, g.principalId, ruleId, d.RuleSetHash, 1, time.Now()); err == nil {
		_ = g.emitter.Emit(context.WithoutCancel(ctx), e)
	}
	refusal := g.messages[d.RuleID]
	switch {
	case d.Verdict == guardrails.VerdictReview:
		refusal = unreviewable
	case refusal == "":
		refusal = defaultRefusal
	}
	return Result{Blocked: true, Refusal: refusal, RuleId: d.RuleID}
}

// review asks for the approval of a statement. It is released only by an
// approval that is used up and recorded.
func (g *Guard) review(ctx context.Context, sessionId string, statement []byte, d guardrails.Decision) (res Result) {
	failed := Result{Blocked: true, Refusal: reviewFailed, RuleId: d.RuleID, Review: true, EndSession: true}
	c := installedReviewChecker()
	if c == nil {
		return failed
	}
	defer func() {
		if recover() != nil {
			res = failed
		}
	}()
	cctx, cancel := context.WithTimeout(ctx, reviewCheckTimeout)
	defer cancel()
	approved, err := c.CheckReview(cctx, sessionId, d.RuleID, bytes.Clone(statement))
	if err != nil {
		return failed
	}
	build := guardrails.NewReviewRequestedEvent
	if approved {
		build = guardrails.NewReviewUsedEvent
	}
	e, err := build(sessionId, g.principalId, d.RuleID, d.RuleSetHash, time.Now())
	if err == nil {
		err = g.emitter.Emit(context.WithoutCancel(ctx), e)
	}
	if approved {
		if err != nil {
			return failed
		}
		return Result{}
	}
	return Result{Blocked: true, Refusal: reviewPending, RuleId: d.RuleID, Review: true}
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
