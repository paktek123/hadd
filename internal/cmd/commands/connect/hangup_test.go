// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

//go:build !windows

package connect

import (
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCancelOnHangup(t *testing.T) {
	cancelled := make(chan struct{})
	stop := cancelOnHangup(func() { close(cancelled) })
	defer stop()
	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGHUP))
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("not cancelled on SIGHUP")
	}
	stop()
	stop() // releasing twice is safe
}
