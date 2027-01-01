// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/paktek123/hadd/internal/aianalyzer"
	"github.com/paktek123/hadd/internal/aianalyzer/anthropicclient"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/sessionguard"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/sessionmask"
	sshproxy "github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/scratch"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/masking"
)

const (
	// sshScratchDir is the sub-directory of recording_storage_path used for the
	// ssh recording scratch store, kept apart from the upstream storage files.
	sshScratchDir = "ssh-scratch"
	// defaultSSHScratchQuota bounds the bytes the ssh scratch store may hold.
	// Writes beyond it fail, which terminates the recorded session (fail closed).
	defaultSSHScratchQuota int64 = 10 << 30
)

// sysEventWriter matches event.WriteSysEvent and lets tests capture output.
type sysEventWriter func(ctx context.Context, op event.Op, msg string, args ...any)

// maskingSysEmitter publishes counts-only masking audit events as worker
// system events. It only forwards the fields of masking.Event.
type maskingSysEmitter struct{ write sysEventWriter }

// Emit implements masking.Emitter.
func (e maskingSysEmitter) Emit(ctx context.Context, ev masking.Event) error {
	if e.write == nil {
		return fmt.Errorf("worker: masking emitter has no writer")
	}
	e.write(ctx, "worker.maskingAudit", string(ev.Type),
		"session_id", ev.SessionId,
		"rule_id", ev.RuleId,
		"detector", ev.Detector,
		"count", ev.Count,
		"window_start", ev.WindowStart.UTC().Format(time.RFC3339),
		"window_end", ev.WindowEnd.UTC().Format(time.RFC3339),
		"principal_id", ev.PrincipalId,
	)
	return nil
}

// guardrailsSysEmitter publishes counts-only guardrails audit events as worker
// system events. It only forwards the fields of guardrails.Event.
type guardrailsSysEmitter struct{ write sysEventWriter }

// Emit implements guardrails.Emitter.
func (e guardrailsSysEmitter) Emit(ctx context.Context, ev guardrails.Event) error {
	if e.write == nil {
		return fmt.Errorf("worker: guardrails emitter has no writer")
	}
	e.write(ctx, "worker.guardrailsAudit", string(ev.Type),
		"session_id", ev.SessionId,
		"rule_id", ev.RuleId,
		"rule_set_hash", ev.RuleSetHash,
		"action", string(ev.Action),
		"decision", string(ev.Decision),
		"count", ev.Count,
		"principal_id", ev.PrincipalId,
		"timestamp", ev.Timestamp.UTC().Format(time.RFC3339),
	)
	return nil
}

// installSSHAuditEmitters installs the counts-only masking and guardrails
// emitters on the registered ssh handler. Installing them enables nothing by
// itself: masking and guardrails stay off unless a session configures them.
func installSSHAuditEmitters(write sysEventWriter) {
	sshproxy.InstallMaskingEmitter(maskingSysEmitter{write: write})
	sessionmask.InstallEmitter(maskingSysEmitter{write: write})
	sshproxy.InstallGuardrailsEmitter(guardrailsSysEmitter{write: write})
	sessionguard.InstallEmitter(guardrailsSysEmitter{write: write})
}

// installSSHReviewChecker installs what the registered ssh handler asks about
// commands under a require_review rule. Without it, a session that has such a
// rule is refused.
func installSSHReviewChecker(c sshproxy.ReviewChecker) {
	sshproxy.InstallReviewChecker(c)
	// The database handlers ask the same about their statements.
	sessionguard.InstallReviewChecker(c)
}

// installSSHRunbookReporter installs what the registered ssh handler reports
// finished runbook runs with.
func installSSHRunbookReporter(r sshproxy.RunbookReporter) { sshproxy.InstallRunbookReporter(r) }

// newSSHScratch builds the ssh recording scratch store under the configured
// recording storage path. It returns nil, nil when no path is configured.
func newSSHScratch(recordingStoragePath string) (*scratch.Store, error) {
	if recordingStoragePath == "" {
		return nil, nil
	}
	return scratch.New(filepath.Join(recordingStoragePath, sshScratchDir), defaultSSHScratchQuota)
}

// recoverSSHScratchFn is replaced by the test of when Start runs recovery.
var recoverSSHScratchFn = recoverSSHScratch

// recoverSSHScratch registers recordings left over from a previous process.
// It never deletes anything. A nil store is a no-op.
func recoverSSHScratch(ctx context.Context, s *scratch.Store, write sysEventWriter) error {
	if s == nil {
		return nil
	}
	orphans, err := sshproxy.RecoverScratch(ctx, s)
	if err != nil {
		return err
	}
	if len(orphans) > 0 && write != nil {
		write(ctx, "worker.recoverSSHScratch", "recovered ssh recording scratch",
			"orphans", len(orphans))
	}
	return nil
}

// analyzerSysAuditor publishes statement analyzer events as worker system
// events. They hold no statement and no model text.
type analyzerSysAuditor struct{ write sysEventWriter }

// Audit implements aianalyzer.Auditor.
func (a analyzerSysAuditor) Audit(ctx context.Context, ev aianalyzer.Event) error {
	if a.write == nil {
		return fmt.Errorf("worker: analyzer auditor has no writer")
	}
	a.write(ctx, "worker.analyzerAudit", "statement_analyzed",
		"session_id", ev.SessionId,
		"target_id", ev.TargetId,
		"principal_id", ev.PrincipalId,
		"rule_id", ev.RuleId,
		"rule_set_hash", ev.RuleSetHash,
		"action", string(ev.Action),
		"level", string(ev.Level),
		"reason", string(ev.Reason),
		"timestamp", ev.Timestamp.UTC().Format(time.RFC3339),
	)
	return nil
}

// installSSHAnalyzer installs the statement analyzer model of the
// analyzer_model block, and reports whether there is one. Without the block
// the analyzer is uninstalled, and a session that requires it is refused.
func installSSHAnalyzer(cfg *config.AnalyzerModel, write sysEventWriter) (bool, error) {
	if cfg == nil {
		sshproxy.InstallAnalyzer(nil, nil)
		return false, nil
	}
	model, err := anthropicclient.New(anthropicclient.Config{APIKey: cfg.ApiKey, Model: cfg.Model, BaseURL: cfg.BaseURL})
	if err != nil {
		return false, err
	}
	sshproxy.InstallAnalyzer(model, analyzerSysAuditor{write: write})
	return true, nil
}

// installSSHSessionInput installs the decoder of the SshSessionInput handler
// argument. The decoder decrypts the injected credential when the input has
// one. A session without one is refused when it starts.
func installSSHSessionInput() { sshproxy.InstallSessionInputDecoder() }
