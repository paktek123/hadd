// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"time"

	sshproxy "github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/upload"
)

// sshFinalizeReporter is the production sshproxy.FinalizeReporter. It publishes
// one worker system event per finalisation so a failed finalisation is never
// silent. The event carries only the session id, the upload status and the
// attempt count; the error text is never included because it may contain
// storage paths or bucket details.
type sshFinalizeReporter struct {
	write sysEventWriter
	// uploaded tells the controller of a verified upload. Without it, or when
	// it fails, the recording record stays in the started state.
	uploaded func(ctx context.Context, sessionID string) error
	// protocol names the recording in the events. Empty means ssh.
	protocol string
}

const (
	uploadReportAttempts = 3
	uploadReportTimeout  = 30 * time.Second
)

// uploadReportDelay is the pause between two reports, replaced by tests.
var uploadReportDelay = 5 * time.Second

var _ sshproxy.FinalizeReporter = sshFinalizeReporter{}

// RecordingFinalized implements sshproxy.FinalizeReporter. It never blocks and
// never fails the session.
func (r sshFinalizeReporter) RecordingFinalized(ctx context.Context, sessionID string, res upload.Result, err error) {
	// The zero Result, returned when nothing was submitted, has the uploaded
	// status too, so an attempt is required. A later failure to remove the
	// scratch data does not undo the upload.
	if r.uploaded != nil && res.Status == upload.StatusUploaded && res.Attempts > 0 && res.Err == nil {
		go r.report(context.WithoutCancel(ctx), sessionID)
	}
	if r.write == nil {
		return
	}
	protocol := r.name()
	msg := protocol + " recording finalized"
	failed := err != nil || res.Err != nil
	if failed {
		msg = protocol + " recording finalization failed"
	}
	r.write(ctx, "worker.sshFinalizeReporter", msg,
		"session_id", sessionID,
		"status", int(res.Status),
		"attempts", res.Attempts,
		"failed", failed,
	)
}

func (r sshFinalizeReporter) name() string {
	if r.protocol == "" {
		return "ssh"
	}
	return r.protocol
}

// report tries a few times, so that a short loss of the controller does not
// leave the record behind.
func (r sshFinalizeReporter) report(ctx context.Context, sessionID string) {
	for attempt := 1; attempt <= uploadReportAttempts; attempt++ {
		reportCtx, cancel := context.WithTimeout(ctx, uploadReportTimeout)
		err := r.uploaded(reportCtx, sessionID)
		cancel()
		if err == nil {
			return
		}
		if attempt < uploadReportAttempts {
			time.Sleep(uploadReportDelay)
		}
	}
	if r.write != nil {
		r.write(ctx, "worker.sshFinalizeReporter", r.name()+" recording upload not reported to the controller", "session_id", sessionID)
	}
}
