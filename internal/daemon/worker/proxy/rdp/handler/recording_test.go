// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handler

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/handshake"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/rdp/relay"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
)

type testRecording struct {
	mu                sync.Mutex
	captured          [][]byte
	captureErr        error
	closed, abandoned int
}

func (r *testRecording) Capture(_ bool, packet []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.captureErr != nil {
		return r.captureErr
	}
	r.captured = append(r.captured, bytes.Clone(packet))
	return nil
}

func (r *testRecording) Close() error { r.mu.Lock(); defer r.mu.Unlock(); r.closed++; return nil }
func (r *testRecording) Abandon()     { r.mu.Lock(); defer r.mu.Unlock(); r.abandoned++ }

type testRecorder struct {
	recording *testRecording
	err       error
}

func (r testRecorder) Start(context.Context, string, string) (Recording, error) {
	if r.err != nil {
		return nil, r.err
	}
	return r.recording, nil
}

func install(t *testing.T, r Recorder) {
	t.Helper()
	InstallRecorder(r)
	t.Cleanup(func() { InstallRecorder(nil) })
}

func recordedInput(t *testing.T) *anypb.Any {
	return pack(t, &services.RdpRecordedSessionInput{Session: goodInput(t)})
}

// tlsLegs is a handshake that only sets up TLS on the two connections.
func tlsLegs(_ context.Context, client, server net.Conn, opts handshake.Options) (*handshake.Conns, error) {
	return &handshake.Conns{
		Client: tls.Server(client, &tls.Config{Certificates: []tls.Certificate{opts.ClientCertificate}}),
		Server: tls.Client(server, &tls.Config{InsecureSkipVerify: true}), //nolint:gosec // test server
		Relay:  relay.Channels{Allowed: []uint16{1003}, IO: 1003},
	}, nil
}

func TestHandler_RecordingRefused(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		recorder Recorder
		pb       *anypb.Any
	}{
		"no recorder":      {pb: recordedInput(t)},
		"cannot start":     {recorder: testRecorder{err: errors.New("bucket secret")}, pb: recordedInput(t)},
		"no session input": {recorder: testRecorder{recording: &testRecording{}}, pb: pack(t, &services.RdpRecordedSessionInput{})},
	} {
		t.Run(name, func(t *testing.T) {
			install(t, tc.recorder)
			pd, dials, _ := testDialer(t)
			client, worker := net.Pipe()
			defer client.Close()
			fn, err := newHandler(tlsLegs)(ctx, ctx, decrypt, worker, pd, connId, tc.pb, nil)
			require.ErrorIs(t, err, errRefused)
			assert.NotContains(t, err.Error(), "secret")
			assert.Nil(t, fn)
			assert.Zero(t, *dials, "a session that cannot be recorded must not reach the server")
			assert.True(t, closed(t, client))
		})
	}
}

// run starts a recorded session and returns its two ends and a channel that is
// closed when the connection has ended.
func run(t *testing.T, open opener) (net.Conn, net.Conn, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	pd, _, accepted := testDialer(t)
	client, worker := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	fn, err := newHandler(open)(context.Background(), ctx, decrypt, worker, pd, connId, recordedInput(t), nil)
	require.NoError(t, err)
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	// The TLS handshakes happen at the first read or write of each leg.
	cert, err := clientCertificate(time.Now().Add(time.Hour))
	require.NoError(t, err)
	userSide := tls.Client(client, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test worker
	serverSide := tls.Server(<-accepted, &tls.Config{Certificates: []tls.Certificate{cert}})
	handshaken := make(chan error, 1)
	go func() { handshaken <- userSide.Handshake() }()
	require.NoError(t, serverSide.Handshake())
	require.NoError(t, <-handshaken)
	return userSide, serverSide, done
}

func wait(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection was not ended")
	}
}

// fastPath is a bitmap update with nothing in it.
var fastPath = []byte{0x00, 0x05, 0x01, 0x00, 0x00}

func TestHandler_Records(t *testing.T) {
	rec := &testRecording{}
	install(t, testRecorder{recording: rec})
	client, server, done := run(t, tlsLegs)
	_, err := server.Write(fastPath)
	require.NoError(t, err)
	read := make([]byte, len(fastPath))
	_, err = io.ReadFull(client, read)
	require.NoError(t, err)
	require.NoError(t, client.Close())
	wait(t, done)
	assert.Equal(t, [][]byte{fastPath}, rec.captured)
	assert.Equal(t, 1, rec.closed)
	assert.Zero(t, rec.abandoned)
}

// A packet that can not be recorded is not forwarded and ends the connection.
func TestHandler_RecordingFails(t *testing.T) {
	rec := &testRecording{captureErr: errors.New("disk full")}
	install(t, testRecorder{recording: rec})
	client, server, done := run(t, tlsLegs)
	_, err := server.Write(fastPath)
	require.NoError(t, err)
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, _ := io.ReadAll(client)
	assert.Empty(t, got)
	wait(t, done)
	assert.Equal(t, 1, rec.closed)
}

func TestHandler_RecordingAbandoned(t *testing.T) {
	rec := &testRecording{}
	install(t, testRecorder{recording: rec})
	pd0, _, _ := testDialer(t)
	_, workerEnd := net.Pipe()
	fn, err := newHandler(func(context.Context, net.Conn, net.Conn, handshake.Options) (*handshake.Conns, error) {
		return nil, handshake.ErrRefused
	})(context.Background(), context.Background(), decrypt, workerEnd, pd0, connId, recordedInput(t), nil)
	require.NoError(t, err)
	fn()
	assert.Equal(t, 1, rec.abandoned)
	assert.Zero(t, rec.closed)

	// And when the server can not be reached.
	rec = &testRecording{}
	install(t, testRecorder{recording: rec})
	pd, err := proxy.NewProxyDialer(context.Background(), func(...proxy.Option) (net.Conn, error) {
		return nil, errors.New("unreachable")
	})
	require.NoError(t, err)
	_, worker := net.Pipe()
	_, err = newHandler(tlsLegs)(context.Background(), context.Background(), decrypt, worker, pd, connId, recordedInput(t), nil)
	require.Error(t, err)
	assert.Equal(t, 1, rec.abandoned)
}
