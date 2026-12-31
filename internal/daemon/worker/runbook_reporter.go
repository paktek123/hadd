// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"time"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/runbook"
	"google.golang.org/protobuf/proto"
)

var errRunbookUnreported = errors.New("worker: the runbook result was not recorded")

// runbookReportAttempts is how often a report is sent before giving up.
const runbookReportAttempts = 3

// runbookReporter implements sshproxy.RunbookReporter with a message encrypted
// with the worker's node credentials.
type runbookReporter struct {
	send  func(context.Context, proto.Message) (proto.Message, error)
	pause time.Duration
}

// ReportRunbookResult succeeds only for an answer that names this session,
// which a relaying worker can not write.
func (r runbookReporter) ReportRunbookResult(ctx context.Context, sessionId string, outcome runbook.Outcome) error {
	if r.send == nil || sessionId == "" || outcome == runbook.OutcomeNone {
		return errRunbookUnreported
	}
	for attempt := 1; ; attempt++ {
		resp, err := r.send(ctx, &pbs.ReportRunbookResultRequest{SessionId: sessionId, Outcome: string(outcome)})
		if got, ok := resp.(*pbs.ReportRunbookResultResponse); err == nil && ok && got.GetRecorded() && got.GetSessionId() == sessionId {
			return nil
		}
		if attempt == runbookReportAttempts {
			return errRunbookUnreported
		}
		select {
		case <-ctx.Done():
			return errRunbookUnreported
		case <-time.After(r.pause):
		}
	}
}
