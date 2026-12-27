// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/worker/recording/scratch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestWorkerStartRecoversSSHScratchFirst shows that Start runs scratch
// recovery exactly once, before it has a controller connection, a session
// manager or a listener, so before any session can be accepted.
func TestWorkerStartRecoversSSHScratchFirst(t *testing.T) {
	tw := NewTestWorker(t, &TestWorkerOpts{DisableAutoStart: true})
	w := tw.Worker()

	stop := errors.New("stop after recovery")
	calls := 0
	old := recoverSSHScratchFn
	t.Cleanup(func() { recoverSSHScratchFn = old })
	recoverSSHScratchFn = func(context.Context, *scratch.Store, sysEventWriter) error {
		calls++
		assert.Nil(t, w.GrpcClientConn.Load(), "no controller connection yet")
		assert.Nil(t, w.sessionManager, "no session manager yet")
		return stop
	}

	err := w.Start()
	require.Error(t, err)
	assert.Contains(t, err.Error(), stop.Error(), "a failed recovery stops the start")
	assert.Equal(t, 1, calls)
}
