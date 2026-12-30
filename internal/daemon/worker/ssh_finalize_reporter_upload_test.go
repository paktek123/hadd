// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/recording/upload"
	"github.com/stretchr/testify/assert"
)

func TestSshFinalizeReporterReportsVerifiedUploads(t *testing.T) {
	old := uploadReportDelay
	uploadReportDelay = time.Millisecond
	t.Cleanup(func() { uploadReportDelay = old })

	for name, tc := range map[string]struct {
		res   upload.Result
		err   error
		fails int
		want  int
	}{
		"uploaded":                  {res: upload.Result{Status: upload.StatusUploaded, Attempts: 1}, want: 1},
		"uploaded, scratch remains": {res: upload.Result{Status: upload.StatusUploaded, Attempts: 1}, err: errors.New("discard"), want: 1},
		"nothing submitted":         {err: errors.New("incomplete")},
		"pending":                   {res: upload.Result{Status: upload.StatusPending, Attempts: 5, Err: errors.New("put")}},
		"invalid":                   {res: upload.Result{Status: upload.StatusInvalid}},
		"retried":                   {res: upload.Result{Status: upload.StatusUploaded, Attempts: 1}, fails: 1, want: 2},
		"given up":                  {res: upload.Result{Status: upload.StatusUploaded, Attempts: 1}, fails: 10, want: uploadReportAttempts},
	} {
		t.Run(name, func(t *testing.T) {
			calls := make(chan string, uploadReportAttempts+1)
			fails := tc.fails
			r := sshFinalizeReporter{uploaded: func(ctx context.Context, sessionId string) error {
				assert.NoError(t, ctx.Err(), "the report does not end with the connection")
				calls <- sessionId
				if fails > 0 {
					fails--
					return errRecordingNotReported
				}
				return nil
			}}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			r.RecordingFinalized(ctx, "s_1234567890", tc.res, tc.err)
			for range tc.want {
				select {
				case got := <-calls:
					assert.Equal(t, "s_1234567890", got)
				case <-time.After(5 * time.Second):
					t.Fatal("no report")
				}
			}
			select {
			case <-calls:
				t.Fatal("unexpected report")
			case <-time.After(50 * time.Millisecond):
			}
		})
	}
}
