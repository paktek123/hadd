// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handler

import (
	"context"
	"sync"
)

// Recording is the recording of one connection.
type Recording interface {
	// Capture records one packet. It is a relay.Capture.
	Capture(fromClient bool, packet []byte) error
	// Close finishes and uploads the recording.
	Close() error
	// Abandon drops a recording of a connection that relayed nothing.
	Abandon()
}

// Recorder starts recordings.
type Recorder interface {
	// Start returns the recording of a connection, or an error when it can not
	// be recorded.
	Start(ctx context.Context, sessionId, connectionId string) (Recording, error)
}

var (
	recorderMu sync.RWMutex
	recorder   Recorder
)

// InstallRecorder sets the Recorder of sessions that must be recorded. It is
// called at worker start. Passing nil uninstalls it, after which those sessions
// are refused.
func InstallRecorder(r Recorder) {
	recorderMu.Lock()
	defer recorderMu.Unlock()
	recorder = r
}

func installedRecorder() Recorder {
	recorderMu.RLock()
	defer recorderMu.RUnlock()
	return recorder
}
