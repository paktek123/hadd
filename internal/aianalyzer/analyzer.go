// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aianalyzer

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
)

// Classifier gives a redacted statement a risk level. An implementation must
// honour ctx and must not keep or log the statement.
type Classifier interface {
	Classify(ctx context.Context, redacted string) (Level, error)
}

// Reason says how a Verdict was reached. It never carries statement or model
// text, so it is safe to record.
type Reason string

// Reasons.
const (
	ReasonNotTriggered    Reason = "not_triggered"
	ReasonClassified      Reason = "classified"
	ReasonCached          Reason = "cached"
	ReasonUnredactable    Reason = "unredactable"
	ReasonBudgetSpent     Reason = "budget_spent"
	ReasonClassifierError Reason = "classifier_error"
	ReasonAuditError      Reason = "audit_error"
	// ReasonApproved is a statement that runs because another user approved it.
	ReasonApproved Reason = "approved"
	// ReasonApprovedBlocked is an approved statement that was rated block and
	// runs because the approver said it should even then.
	ReasonApprovedBlocked Reason = "approved_blocked"
	// ReasonApprovedUnrated is an approved statement that runs although it
	// could not be rated this time. The user is warned.
	ReasonApprovedUnrated Reason = "approved_unrated"
	// ReasonNotInspectable is a request refused because the statements it
	// would run can not be seen.
	ReasonNotInspectable Reason = "not_inspectable"
)

// Verdict is the decision for one statement. Level is empty when the
// statement was not classified.
type Verdict struct {
	Action Action
	Level  Level
	Reason Reason
}

// Config is what an Analyzer needs. Every field except Trigger, PrincipalId,
// RuleId and RuleSetHash is required.
type Config struct {
	Classifier Classifier
	Trigger    Trigger
	Table      Table
	Cache      *Cache[Level]
	// Auditor records every triggered evaluation.
	Auditor Auditor
	// SessionId and TargetId identify the session in events.
	SessionId string
	TargetId  string
	// PrincipalId is the user of the session, and RuleId and RuleSetHash say
	// which rule decides. They are recorded in events.
	PrincipalId string
	RuleId      string
	RuleSetHash string
	// Timeout bounds one classification.
	Timeout time.Duration
	// MaxCalls is the number of classifier calls the Analyzer may make.
	MaxCalls int
}

// ErrInvalidConfig is returned by NewAnalyzer for a missing or invalid field.
var ErrInvalidConfig = errors.New("aianalyzer: invalid analyzer config")

// Analyzer decides what to do with each statement. Use one per session, so the
// call budget is per session. It is safe for concurrent use.
type Analyzer struct {
	cfg   Config
	calls atomic.Int64
}

// NewAnalyzer returns an Analyzer.
func NewAnalyzer(cfg Config) (*Analyzer, error) {
	if cfg.Classifier == nil || len(cfg.Table.actions) == 0 || cfg.Cache == nil ||
		cfg.Auditor == nil || cfg.SessionId == "" || cfg.TargetId == "" ||
		cfg.Timeout <= 0 || cfg.MaxCalls <= 0 {
		return nil, ErrInvalidConfig
	}
	return &Analyzer{cfg: cfg}, nil
}

// Evaluate returns the decision for a statement. A statement the trigger does
// not match is allowed and not sent. Every other statement is sent only after
// Redact. When it can not be classified, for any reason, the action is the
// Table's OnFailure action. A nil Analyzer blocks. Every triggered
// evaluation is audited; a statement whose event can not be written is
// blocked, whatever the Table says.
func (a *Analyzer) Evaluate(ctx context.Context, statement string) Verdict {
	if a == nil {
		return Verdict{Action: ActionBlock, Reason: ReasonClassifierError}
	}
	if !a.cfg.Trigger.Matches(statement) {
		return Verdict{Action: ActionAllow, Reason: ReasonNotTriggered}
	}
	v := a.classify(ctx, statement)
	if err := a.record(ctx, v); err != nil {
		return Verdict{Action: ActionBlock, Reason: ReasonAuditError}
	}
	return v
}

// Refuse records that a request was refused because its statements can not be
// seen. The caller refuses the request whatever this returns.
func (a *Analyzer) Refuse(ctx context.Context) error {
	if a == nil {
		return ErrInvalidConfig
	}
	return a.record(ctx, Verdict{Action: ActionBlock, Reason: ReasonNotInspectable})
}

// Approved records that a statement v refused runs because it was approved.
// The action is warn when the statement could not be rated. The caller must
// refuse the statement when this returns an error.
func (a *Analyzer) Approved(ctx context.Context, v Verdict) error {
	if a == nil {
		return ErrInvalidConfig
	}
	out := Verdict{Action: ActionAllow, Level: v.Level, Reason: ReasonApproved}
	switch {
	case v.Level == "":
		out.Action, out.Reason = ActionWarn, ReasonApprovedUnrated
	case v.Action == ActionBlock:
		out.Reason = ReasonApprovedBlocked
	}
	return a.record(ctx, out)
}

// record writes the event of a verdict. A cancelled session must not lose the
// record of its last statement.
func (a *Analyzer) record(ctx context.Context, v Verdict) error {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	return a.cfg.Auditor.Audit(actx, Event{
		SessionId:   a.cfg.SessionId,
		TargetId:    a.cfg.TargetId,
		PrincipalId: a.cfg.PrincipalId,
		RuleId:      a.cfg.RuleId,
		RuleSetHash: a.cfg.RuleSetHash,
		Action:      v.Action,
		Level:       v.Level,
		Reason:      v.Reason,
		Timestamp:   time.Now(),
	})
}

// classify decides a triggered statement.
func (a *Analyzer) classify(ctx context.Context, statement string) Verdict {
	failed := func(r Reason) Verdict { return Verdict{Action: a.cfg.Table.OnFailure(), Reason: r} }
	// Redact first: it also bounds the size of what is hashed for the cache.
	redacted, err := Redact(statement)
	if err != nil {
		return failed(ReasonUnredactable)
	}
	if l, ok := a.cfg.Cache.Get(statement); ok {
		return Verdict{Action: a.cfg.Table.Action(l), Level: l, Reason: ReasonCached}
	}
	if a.calls.Add(1) > int64(a.cfg.MaxCalls) {
		return failed(ReasonBudgetSpent)
	}
	cctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	l, err := a.cfg.Classifier.Classify(cctx, redacted)
	// An answer that arrives after the deadline is not used.
	if err != nil || cctx.Err() != nil || (l != LevelLow && l != LevelMedium && l != LevelHigh) {
		return failed(ReasonClassifierError)
	}
	a.cfg.Cache.Put(statement, l)
	return Verdict{Action: a.cfg.Table.Action(l), Level: l, Reason: ReasonClassified}
}
