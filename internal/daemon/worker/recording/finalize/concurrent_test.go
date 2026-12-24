// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package finalize

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/worker/recording/upload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type nopScratch struct{}

func (nopScratch) Finish(string) error         { return nil }
func (nopScratch) Path(string) (string, error) { return "/tmp/r", nil }
func (nopScratch) MarkUploaded(string) error   { return nil }
func (nopScratch) Discard(string) error        { return nil }

type blockingSub struct{ started, release chan struct{} }

func (b blockingSub) Submit(_ context.Context, rec upload.Recording) upload.Result {
	if rec.SessionID == "s_slow" {
		close(b.started)
		<-b.release
	}
	return upload.Result{Status: upload.StatusUploaded}
}

func TestFinalize_SlowUploadDoesNotBlockOthers(t *testing.T) {
	sub := blockingSub{started: make(chan struct{}), release: make(chan struct{})}
	f, err := New(nopScratch{}, sub)
	require.NoError(t, err)

	slow := make(chan error, 1)
	go func() {
		_, err := f.Finalize(context.Background(), "s_slow")
		slow <- err
	}()
	<-sub.started

	_, err = f.Finalize(context.Background(), "s_other")
	require.NoError(t, err)

	// A second call for the busy session gives up with its context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = f.Finalize(ctx, "s_slow")
	assert.ErrorIs(t, err, context.Canceled)

	close(sub.release)
	require.NoError(t, <-slow)
}
