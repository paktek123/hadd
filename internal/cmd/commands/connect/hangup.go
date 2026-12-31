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
//
// A hangup that is already ignored (nohup) stays ignored: asking to be told
// about it would turn it on again. The process then survives, so there is
// nothing to clean up.
func cancelOnHangup(cancel func()) (stop func()) {
	if signal.Ignored(syscall.SIGHUP) {
		return func() {}
	}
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

// writesCredentialFile reports whether the client helper of this subcommand may
// write a brokered password or private key to a temporary file that is removed
// when the command ends. kube does too, and installs its own handler once it
// knows it has a credential.
func writesCredentialFile(subcommand string) bool {
	switch subcommand {
	case "ssh", "postgres", "mysql", "mssql", "cassandra":
		return true
	}
	return false
}

// cancelOnHangupForCredentialFiles keeps a closed terminal from killing the
// process before the credential files are removed. It does nothing for a
// subcommand that writes none.
func (c *Command) cancelOnHangupForCredentialFiles() (stop func()) {
	if !writesCredentialFile(c.Func) {
		return func() {}
	}
	return cancelOnHangup(c.proxyCancel)
}
