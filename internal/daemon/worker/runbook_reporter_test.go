// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"testing"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/runbook"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/proto"
)

func TestRunbookReporter(t *testing.T) {
	ctx := context.Background()
	ok := &pbs.ReportRunbookResultResponse{SessionId: "s_1", Recorded: true}

	var sent []proto.Message
	answers := []proto.Message{nil, ok}
	r := runbookReporter{send: func(_ context.Context, m proto.Message) (proto.Message, error) {
		sent = append(sent, m)
		a := answers[len(sent)-1]
		if a == nil {
			return nil, errors.New("down")
		}
		return a, nil
	}}
	assert.NoError(t, r.ReportRunbookResult(ctx, "s_1", runbook.OutcomeSuccess))
	assert.Len(t, sent, 2, "a failed report is sent again")
	assert.True(t, proto.Equal(&pbs.ReportRunbookResultRequest{SessionId: "s_1", Outcome: "success"}, sent[1]))

	// An answer about another session, or none, is not a record.
	for _, answer := range []proto.Message{
		&pbs.ReportRunbookResultResponse{SessionId: "s_2", Recorded: true},
		&pbs.ReportRunbookResultResponse{SessionId: "s_1"},
		&pbs.ReportRunbookResultRequest{SessionId: "s_1"},
	} {
		calls := 0
		r := runbookReporter{send: func(context.Context, proto.Message) (proto.Message, error) {
			calls++
			return answer, nil
		}}
		assert.Error(t, r.ReportRunbookResult(ctx, "s_1", runbook.OutcomeFailure))
		assert.Equal(t, runbookReportAttempts, calls)
	}
}
