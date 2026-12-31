// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"bytes"
	"context"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/observe"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// An observer that reads nothing must not slow the session down, and one that
// reads gets the terminal output only.
func TestServe_ObserversSeeOutput(t *testing.T) {
	ft := newFakeTarget(t)
	ft.acceptPrograms = true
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
	stderr, err := sess.StderrPipe()
	require.NoError(t, err)
	require.NoError(t, sess.Shell())
	// The user is told that someone watches.
	told := make(chan string, 1)
	go func() {
		p, _ := io.ReadAll(stderr)
		told <- string(p)
	}()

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
	assert.Equal(t, watchedNotice, <-told, "once, whatever the output")
}

// Only a shell or a command with a pty is shown: a session channel also carries
// file transfers.
func TestServe_ObserversSeeTerminalsOnly(t *testing.T) {
	start := func(name, value string, wantReply bool) func(*testing.T, *ssh.Session) {
		return func(t *testing.T, s *ssh.Session) {
			var payload []byte
			if name != "shell" {
				payload = ssh.Marshal(struct{ V string }{value})
			}
			_, err := s.SendRequest(name, wantReply, payload)
			require.NoError(t, err)
		}
	}
	pty := func(t *testing.T, s *ssh.Session) {
		require.NoError(t, s.RequestPty("xterm", 24, 80, nil))
	}
	shell := start("shell", "", true)
	for name, tc := range map[string]struct {
		requests []func(*testing.T, *ssh.Session)
		seen     bool
	}{
		"shell":                        {[]func(*testing.T, *ssh.Session){shell}, true},
		"shell with pty":               {[]func(*testing.T, *ssh.Session){pty, shell}, true},
		"shell, no reply asked":        {[]func(*testing.T, *ssh.Session){start("shell", "", false)}, true},
		"command with pty":             {[]func(*testing.T, *ssh.Session){pty, start("exec", "top", true)}, true},
		"refused subsystem then shell": {[]func(*testing.T, *ssh.Session){start("subsystem", "refused", true), shell}, true},
		"second program":               {[]func(*testing.T, *ssh.Session){shell, start("subsystem", "sftp", true)}, true},
		"nothing started":              {nil, false},
		"sftp":                         {[]func(*testing.T, *ssh.Session){start("subsystem", "sftp", true)}, false},
		"sftp with pty":                {[]func(*testing.T, *ssh.Session){pty, start("subsystem", "sftp", true)}, false},
		"scp":                          {[]func(*testing.T, *ssh.Session){start("exec", "scp -f file", true)}, false},
		"sftp then shell":              {[]func(*testing.T, *ssh.Session){start("subsystem", "sftp", true), shell}, false},
		"scp then pty":                 {[]func(*testing.T, *ssh.Session){start("exec", "scp -f file", true), pty}, false},
	} {
		t.Run(name, func(t *testing.T) {
			ft := newFakeTarget(t)
			ft.acceptPrograms = true
			b := observe.New()
			sub, err := b.Subscribe()
			require.NoError(t, err)
			client, done := startServe(t, context.Background(), okAuth(), ft, withOutputTee(b))
			sess, err := client.NewSession()
			require.NoError(t, err)
			stdin, err := sess.StdinPipe()
			require.NoError(t, err)
			stdout, err := sess.StdoutPipe()
			require.NoError(t, err)
			for _, r := range tc.requests {
				r(t, sess)
			}
			if tc.seen {
				// Requests and data travel apart, and the fake target echoes
				// whether or not a program runs. A real one says nothing before
				// it has the request, so wait for that when no reply did.
				require.Eventually(t, func() bool {
					got := ft.seen(&ft.reqTypes)
					return slices.Contains(got, "shell") || slices.Contains(got, "exec")
				}, 5*time.Second, time.Millisecond)
			}
			_, err = stdin.Write([]byte("data"))
			require.NoError(t, err)
			_, err = io.ReadFull(stdout, make([]byte, 4))
			require.NoError(t, err)

			require.NoError(t, client.Close())
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Serve did not return")
			}
			require.NoError(t, b.Close())
			var seen []byte
			for p := range sub.C() {
				seen = append(seen, p...)
			}
			if tc.seen {
				assert.Equal(t, "data", string(seen))
			} else {
				assert.Empty(t, seen)
			}
		})
	}
}

// Observers get the output after the masking of the session, and the size of
// its terminal.
func TestServe_ObserversSeeMaskedOutputAndSize(t *testing.T) {
	ft := newFakeTarget(t)
	ft.acceptPrograms = true
	b := observe.New()
	sub, err := b.Subscribe()
	require.NoError(t, err)
	client, done := startServe(t, context.Background(), okAuth(), newMaskingUpstream(ft, goodPolicy()), withOutputTee(b))
	sess, err := client.NewSession()
	require.NoError(t, err)
	stdin, err := sess.StdinPipe()
	require.NoError(t, err)
	stdout, err := sess.StdoutPipe()
	require.NoError(t, err)
	size := func(cols, rows uint32) {
		t.Helper()
		select {
		case got := <-sub.Sizes():
			assert.Equal(t, observe.Size{Cols: cols, Rows: rows}, got)
		case <-time.After(5 * time.Second):
			t.Fatal("no size")
		}
	}
	require.NoError(t, sess.RequestPty("xterm", 24, 80, nil))
	size(80, 24)
	require.NoError(t, sess.Shell())
	require.NoError(t, sess.WindowChange(40, 100))
	size(100, 40)

	_, err = stdin.Write([]byte("key=" + canaryKey + "\n"))
	require.NoError(t, err)
	require.NoError(t, stdin.Close())
	echoed, err := io.ReadAll(stdout)
	require.NoError(t, err)
	require.NoError(t, client.Close())
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
	require.NoError(t, b.Close())
	var seen bytes.Buffer
	for p := range sub.C() {
		seen.Write(p)
	}
	assert.NotContains(t, seen.String(), canaryKey)
	assert.Contains(t, seen.String(), "[REDACTED:")
	assert.Equal(t, string(echoed), seen.String())
}
