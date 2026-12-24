// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"os"
	"os/signal"
	"sync"
	"syscall"
)

// cancelOnHangup calls cancel when the process receives SIGHUP, so that the
// session ends and deferred cleanups run. The returned function releases the
// signal handler; it may be called more than once.
func cancelOnHangup(cancel func()) (stop func()) {
	hup := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		select {
		case <-hup:
			cancel()
		case <-done:
		}
	}()
	return sync.OnceFunc(func() {
		signal.Stop(hup)
		close(done)
	})
}
