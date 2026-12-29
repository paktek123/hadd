// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package sessionmask builds the masking of a session from the rule sets the
// controller delivered, for the protocol handlers other than ssh. It fails
// closed, and its errors carry no rule text and no session content.
package sessionmask

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rulesets"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/masking"
)

// auditWindow is the aggregation window of the counts-only audit events.
const auditWindow = 10 * time.Second

// ErrMask means something could not be masked or its audit failed.
var ErrMask = errors.New("masking failed")

var (
	emitterMu sync.RWMutex
	emitter   masking.Emitter
)

// InstallEmitter installs the emitter of the counts-only masking audit events.
// Without one, sessions with masking rules are refused.
func InstallEmitter(em masking.Emitter) {
	emitterMu.Lock()
	defer emitterMu.Unlock()
	emitter = em
}

func installedEmitter() masking.Emitter {
	emitterMu.RLock()
	defer emitterMu.RUnlock()
	return emitter
}

// Masking is the masking of one session.
type Masking struct {
	// Policy holds the rules of the session.
	Policy *masking.Policy
	// PrincipalID is the user of the session, for the audit events.
	PrincipalID string
	// Emitter publishes the audit events. It is required.
	Emitter masking.Emitter
}

// FromRuleSets builds the masking of a session from the delivered rule sets.
// It refuses any set but a masking one, a set it can not verify, and a rule it
// can not decide on.
func FromRuleSets(ctx context.Context, sets *services.SessionRuleSets, targetId, principalId string) (*Masking, error) {
	refused := errors.New("the session rule sets were refused")
	for _, s := range sets.GetRuleSets() {
		if s.GetKind() != services.SessionRuleSet_KIND_MASKING {
			return nil, errors.New("the session requires rule sets that this protocol can not enforce")
		}
	}
	var rules []masking.Rule
	decode := func(_ services.SessionRuleSet_Kind, compiled []byte) (string, error) {
		r, err := masking.DecodeRules(compiled, masking.DefaultLimits())
		if err != nil {
			return "", refused
		}
		rules = r
		return masking.HashRules(r), nil
	}
	required := map[services.SessionRuleSet_Kind]bool{services.SessionRuleSet_KIND_MASKING: true}
	if _, err := rulesets.Verify(ctx, sets, required, decode); err != nil {
		return nil, refused
	}
	in := masking.PolicyInput{
		Session: masking.SessionInfo{TargetID: targetId, PrincipalIDs: []string{principalId}},
	}
	facts := rulesets.SessionFacts{TargetID: targetId, PrincipalIDs: in.Session.PrincipalIDs}
	for _, r := range rules {
		sel := r.AppliesTo
		if r.Enabled && rulesets.SelectorsUndecidable(sel.AllTargets, sel.TargetIDs, sel.ScopeIDs, sel.RoleIDs, sel.PrincipalIDs, facts) {
			return nil, refused
		}
		in.Rules = append(in.Rules, masking.PolicyRule{Rule: r, Origin: masking.OriginParent})
	}
	policy, err := masking.EffectivePolicy(in)
	if err != nil {
		return nil, refused
	}
	em := installedEmitter()
	if em == nil || principalId == "" {
		return nil, errors.New("masking can not be audited")
	}
	return &Masking{Policy: policy, PrincipalID: principalId, Emitter: em}, nil
}

// Masker masks what one connection receives from its server and counts the
// redactions.
type Masker struct {
	ctx    context.Context
	policy *masking.Policy
	audit  *masking.Aggregator
	failed atomic.Bool
}

// NewMasker returns the masker of one connection of the session.
func (m *Masking) NewMasker(ctx context.Context, sessionId string) (*Masker, error) {
	audit, err := masking.NewAggregator(sessionId, m.PrincipalID, auditWindow, m.Emitter, nil)
	if err != nil {
		return nil, ErrMask
	}
	return &Masker{ctx: context.WithoutCancel(ctx), policy: m.Policy, audit: audit}, nil
}

// NewRedactor returns a redactor over w whose redactions are counted.
func (m *Masker) NewRedactor(w io.Writer) (*masking.Redactor, error) {
	return m.policy.NewRedactor(w, masking.WithOnRedact(func(detector string, n int) {
		if err := m.audit.Add(m.ctx, m.policy.RuleSetHash(), detector, n); err != nil {
			m.failed.Store(true)
		}
	}))
}

// Value masks one whole value, such as a column of a row.
func (m *Masker) Value(b []byte) ([]byte, error) {
	var out bytes.Buffer
	r, err := m.NewRedactor(&out)
	if err != nil {
		return nil, ErrMask
	}
	if _, err := r.Write(b); err != nil {
		return nil, ErrMask
	}
	if r.Close() != nil || m.Failed() {
		return nil, ErrMask
	}
	return out.Bytes(), nil
}

// Failed reports whether an audit event could not be written.
func (m *Masker) Failed() bool { return m.failed.Load() }

// Flush emits the pending counts. A failure is sticky.
func (m *Masker) Flush() error {
	if err := m.audit.Flush(m.ctx); err != nil {
		m.failed.Store(true)
	}
	if m.Failed() {
		return ErrMask
	}
	return nil
}
