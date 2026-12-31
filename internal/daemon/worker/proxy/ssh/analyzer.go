// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/paktek123/hadd/internal/aianalyzer"
	herrors "github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rulesets"
)

// Bounds of the statement analyzer of one session.
const (
	analyzerTimeout   = 30 * time.Second
	analyzerMaxCalls  = 100
	analyzerCacheSize = 256
	analyzerCacheTTL  = 10 * time.Minute
)

// errAnalyzer is returned to the relay when the analyzer refuses a request.
var errAnalyzer = errors.New("ssh: the statement analyzer refused the request")

var (
	analyzerMu     sync.RWMutex
	analyzerModel  aianalyzer.Classifier
	analyzerAudit  aianalyzer.Auditor
	sessionAnalyze = &analyzerRegistry{}
)

// InstallAnalyzer sets the model and the audit sink of the statement analyzer.
// A nil value uninstalls: sessions that require the analyzer are then refused.
func InstallAnalyzer(model aianalyzer.Classifier, audit aianalyzer.Auditor) {
	analyzerMu.Lock()
	defer analyzerMu.Unlock()
	analyzerModel, analyzerAudit = model, audit
}

// analyzerRegistry keeps one analyzer per session until the session expires,
// so that the connections of a session share its model call budget.
type analyzerRegistry struct {
	mu sync.Mutex
	m  map[string]analyzerEntry
}

type analyzerEntry struct {
	analyzer *sessionAnalyzer
	until    time.Time
}

func (r *analyzerRegistry) get(sessionId string, until time.Time, create func() (*sessionAnalyzer, error)) (*sessionAnalyzer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	for id, e := range r.m {
		if now.After(e.until) {
			delete(r.m, id)
		}
	}
	if e, ok := r.m[sessionId]; ok {
		return e.analyzer, nil
	}
	a, err := create()
	if err != nil {
		return nil, err
	}
	if r.m == nil {
		r.m = map[string]analyzerEntry{}
	}
	r.m[sessionId] = analyzerEntry{analyzer: a, until: until}
	return a, nil
}

// sessionAnalyzer is the analyzer of one session. interactive is what happens
// to a request whose statements can not be seen.
type sessionAnalyzer struct {
	*aianalyzer.Analyzer
	refuseUnseen bool
	// reviews is set when the rule holds commands for approval, and
	// sessionId and reviewRuleId are what it is asked about.
	reviews      ReviewChecker
	sessionId    string
	reviewRuleId string
}

// approved reports whether an approval releases cmd, which v refused. unrated
// says that the command runs without having been rated, which the user is
// told. A command rated block needs an approval that says it runs even then.
// Every failure is a no.
func (a *sessionAnalyzer) approved(ctx context.Context, v aianalyzer.Verdict, cmd []byte) (approved, unrated bool) {
	// A command that could not be audited does not run.
	if isNilValue(a.reviews) || v.Reason == aianalyzer.ReasonAuditError {
		return false, false
	}
	defer func() {
		if recover() != nil {
			approved, unrated = false, false
		}
	}()
	cctx, cancel := context.WithTimeout(ctx, reviewCheckTimeout)
	defer cancel()
	var ok bool
	var err error
	// Only a held command asks for a review.
	if v.Action == aianalyzer.ActionRequireApproval {
		ok, err = a.reviews.CheckReview(cctx, a.sessionId, a.reviewRuleId, bytes.Clone(cmd))
	} else {
		ok, err = a.reviews.UseApproval(cctx, a.sessionId, a.reviewRuleId, bytes.Clone(cmd), v.Level != "")
	}
	if err != nil || !ok || a.Approved(ctx, v) != nil {
		return false, false
	}
	return true, v.Level == ""
}

// unratedWarning is shown to the user whose approved command runs without
// having been rated.
const unratedWarning = "hadd: warning: this command could not be rated. It runs because it was approved.\r\n"

// AnalyzerInput is the analyzer configuration of one session.
type AnalyzerInput struct {
	Trigger aianalyzer.Trigger
	Table   aianalyzer.Table
	// PrincipalId, RuleId and RuleSetHash are recorded in events.
	PrincipalId string
	RuleId      string
	RuleSetHash string
}

// analyzerInputFromRuleSets returns the analyzer configuration of a session
// from the delivered rule sets, or nil when they carry none. A set that does
// not verify, or that has no rule for targetId, refuses the session.
func analyzerInputFromRuleSets(ctx context.Context, sets *services.SessionRuleSets, targetId string) (*AnalyzerInput, error) {
	const op = "ssh.analyzerInputFromRuleSets"
	only := &services.SessionRuleSets{}
	for _, s := range sets.GetRuleSets() {
		if s.GetKind() == services.SessionRuleSet_KIND_ANALYZER {
			only.RuleSets = append(only.RuleSets, s)
		}
	}
	if len(only.RuleSets) == 0 {
		return nil, nil
	}
	refused := func() error {
		return herrors.New(ctx, herrors.InvalidParameter, op, "analyzer rule set refused")
	}
	verified, err := rulesets.Verify(ctx, only, nil, recomputeRuleSetHash)
	if err != nil || len(verified) != 1 {
		return nil, refused()
	}
	policy, err := aianalyzer.DecodePolicy(verified[0].Compiled)
	if err != nil {
		return nil, refused()
	}
	trigger, table, ok := policy.ForTarget(targetId)
	if !ok {
		return nil, refused()
	}
	return &AnalyzerInput{
		Trigger:     trigger,
		Table:       table,
		RuleId:      policy.RuleFor(targetId),
		RuleSetHash: only.RuleSets[0].GetSetHash(),
	}, nil
}

// analyzerOption builds the handler option that enforces the analyzer for cfg.
func analyzerOption(ctx context.Context, cfg SessionConfig) (HandleOption, error) {
	const op = "ssh.analyzerOption"
	analyzerMu.RLock()
	model, audit := analyzerModel, analyzerAudit
	analyzerMu.RUnlock()
	if model == nil || audit == nil {
		return nil, herrors.New(ctx, herrors.InvalidParameter, op, "no statement analyzer model is configured")
	}
	id := cfg.Authorization.SessionId
	var reviews ReviewChecker
	if cfg.Analyzer.Table.NeedsApprovals() {
		reviews = installedReviewChecker()
		if isNilValue(reviews) {
			return nil, herrors.New(ctx, herrors.InvalidParameter, op, "commands held for approval can not be checked")
		}
	}
	a, err := sessionAnalyze.get(id, cfg.Authorization.Expiry, func() (*sessionAnalyzer, error) {
		cache, err := aianalyzer.NewCache[aianalyzer.Level](analyzerCacheSize, analyzerCacheTTL)
		if err != nil {
			return nil, err
		}
		a, err := aianalyzer.NewAnalyzer(aianalyzer.Config{
			Classifier:  model,
			Trigger:     cfg.Analyzer.Trigger,
			Table:       cfg.Analyzer.Table,
			Cache:       cache,
			Auditor:     audit,
			SessionId:   id,
			TargetId:    cfg.TargetId,
			PrincipalId: cfg.Analyzer.PrincipalId,
			RuleId:      cfg.Analyzer.RuleId,
			RuleSetHash: cfg.Analyzer.RuleSetHash,
			Timeout:     analyzerTimeout,
			MaxCalls:    analyzerMaxCalls,
		})
		if err != nil {
			return nil, err
		}
		return &sessionAnalyzer{
			Analyzer:     a,
			refuseUnseen: cfg.Analyzer.Table.OnFailure() == aianalyzer.ActionBlock,
			reviews:      reviews,
			sessionId:    id,
			reviewRuleId: aianalyzer.ReviewRuleId(cfg.Analyzer.RuleId),
		}, nil
	})
	if err != nil {
		return nil, herrors.New(ctx, herrors.InvalidParameter, op, "statement analyzer unusable")
	}
	return withAnalyzer(a), nil
}

func withAnalyzer(a *sessionAnalyzer) HandleOption {
	return func(o *handleOptions) { o.analyzer = a }
}

type analyzerUpstream struct {
	inner    Upstream
	analyzer *sessionAnalyzer
	// runbookEnv allows the parameter variables of a runbook run. It is kept
	// here and not on the analyzer, which the connections of a session share.
	runbookEnv bool
}

func (u *analyzerUpstream) Dial(ctx context.Context) (UpstreamConn, error) {
	c, err := u.inner.Dial(ctx)
	if err != nil {
		return nil, err
	}
	return &analyzerConn{UpstreamConn: c, analyzer: u.analyzer, ctx: ctx, runbookEnv: u.runbookEnv}, nil
}

type analyzerConn struct {
	UpstreamConn
	analyzer   *sessionAnalyzer
	ctx        context.Context
	runbookEnv bool
}

func (c *analyzerConn) OpenChannel(name string, data []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	ch, reqs, err := c.UpstreamConn.OpenChannel(name, data)
	if err != nil {
		return nil, nil, err
	}
	return &analyzerChannel{Channel: ch, conn: c}, reqs, nil
}

type analyzerChannel struct {
	ssh.Channel
	conn *analyzerConn

	// warnings is the writing end of what Stderr returns, when the session can
	// run an approved command.
	stderrOnce sync.Once
	stderr     io.ReadWriter
	warnings   *io.PipeWriter
	reader     *io.PipeReader
}

// Stderr returns the error output of the target. When the rule holds commands
// for approval, the warnings of the analyzer are part of it.
func (c *analyzerChannel) Stderr() io.ReadWriter {
	c.stderrOnce.Do(func() {
		inner := c.Channel.Stderr()
		if isNilValue(c.conn.analyzer.reviews) {
			c.stderr = inner
			return
		}
		r, w := io.Pipe()
		c.reader, c.warnings = r, w
		c.stderr = struct {
			io.Reader
			io.Writer
		}{r, inner}
		go func() {
			_, err := io.Copy(w, inner)
			_ = w.CloseWithError(err)
		}()
	})
	return c.stderr
}

// warn writes text to the error output the user sees, and reports whether it
// was taken.
func (c *analyzerChannel) warn(text string) bool {
	c.Stderr()
	if c.warnings == nil {
		return false
	}
	_, err := io.WriteString(c.warnings, text)
	return err == nil
}

// Close closes the channel and ends what Stderr returned.
func (c *analyzerChannel) Close() error {
	c.Stderr()
	if c.reader != nil {
		_ = c.reader.Close()
	}
	return c.Channel.Close()
}

func (c *analyzerChannel) SendRequest(name string, wantReply bool, payload []byte) (bool, error) {
	a := c.conn.analyzer
	switch name {
	case "exec":
		cmd, ok := parseExec(payload)
		if !ok {
			c.refused()
			return false, errAnalyzer
		}
		switch v := a.Evaluate(c.conn.ctx, string(cmd)); v.Action {
		case aianalyzer.ActionAllow, aianalyzer.ActionWarn:
		default:
			// An approval covers the command only, not the parameters of a
			// runbook run, so a run is never released by one.
			if c.conn.runbookEnv {
				return false, errAnalyzer
			}
			approved, unrated := a.approved(c.conn.ctx, v, cmd)
			// The warning goes first. A command whose user can not be warned
			// does not run.
			if !approved || (unrated && !c.warn(unratedWarning)) {
				return false, errAnalyzer
			}
		}
	case "shell", "subsystem":
		// The statements typed into these are not seen.
		if a.refuseUnseen {
			c.refused()
			return false, errAnalyzer
		}
	case "env":
		// A variable such as PATH changes what a command runs.
		if a.refuseUnseen && !allowedEnv(payload, c.conn.runbookEnv) {
			return false, nil
		}
	}
	return c.Channel.SendRequest(name, wantReply, payload)
}

// refused records a request refused without being classified. The request is
// refused whether or not the event can be written.
func (c *analyzerChannel) refused() {
	_ = c.conn.analyzer.Refuse(c.conn.ctx)
}
