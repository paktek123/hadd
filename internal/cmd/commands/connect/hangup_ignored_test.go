// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

//go:build !windows

package connect

import (
	"os"
	"os/signal"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Not parallel: it changes the process wide handling of SIGHUP.
func TestCancelOnHangup_LeavesAnIgnoredHangupIgnored(t *testing.T) {
	signal.Ignore(syscall.SIGHUP)
	// Only Notify stops a signal being ignored; Reset alone does not.
	t.Cleanup(func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGHUP)
		signal.Stop(c)
	})
	stop := cancelOnHangup(func() { t.Error("cancelled") })
	defer stop()
	assert.True(t, signal.Ignored(syscall.SIGHUP))
}
