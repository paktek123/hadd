// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/observe"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An observer that reads nothing must not slow the session down, and one that
// reads gets the terminal output only.
func TestServe_ObserversSeeOutput(t *testing.T) {
	ft := newFakeTarget(t)
	b := observe.New()
	stalled, err := b.Subscribe()
	require.NoError(t, err)
	reading, err := b.Subscribe()
	require.NoError(t, err)
	var seen bytes.Buffer
	read := make(chan struct{})
	go func() {
		defer close(read)
		for p := range reading.C() {
			seen.Write(p)
		}
	}()

	client, done := startServe(t, context.Background(), okAuth(), ft, withOutputTee(b))
	sess, err := client.NewSession()
	require.NoError(t, err)
	stdin, err := sess.StdinPipe()
	require.NoError(t, err)
	stdout, err := sess.StdoutPipe()
	require.NoError(t, err)

	// One echo at a time: more writes than the queue of an observer holds.
	buf := make([]byte, 1)
	for range observe.DefaultQueueLen + 10 {
		_, err = stdin.Write([]byte("x"))
		require.NoError(t, err)
		_, err = io.ReadFull(stdout, buf)
		require.NoError(t, err)
	}
	assert.True(t, stalled.Lagged())
	assert.False(t, reading.Lagged())

	require.NoError(t, client.Close())
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
	require.NoError(t, b.Close())
	<-read
	assert.Equal(t, bytes.Repeat([]byte("x"), observe.DefaultQueueLen+10), seen.Bytes())
}
