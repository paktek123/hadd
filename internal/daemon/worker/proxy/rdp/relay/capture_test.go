// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type captured struct {
	fromClient bool
	packet     string
}

func startCaptured(t *testing.T, capture Capture) legs {
	t.Helper()
	client, clientLeg := net.Pipe()
	server, serverLeg := net.Pipe()
	l := legs{client: client, server: server, done: make(chan error, 1)}
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	require.NoError(t, client.SetDeadline(time.Now().Add(10*time.Second)))
	require.NoError(t, server.SetDeadline(time.Now().Add(10*time.Second)))
	go func() { l.done <- RunCaptured(context.Background(), clientLeg, serverLeg, testChannels, capture) }()
	return l
}

func TestRunCaptured_RecordsWhatPasses(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var got []captured
	l := startCaptured(t, func(fromClient bool, packet []byte) error {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, captured{fromClient, string(packet)})
		return nil
	})
	sent := data(sendDataRequest, 1003, clientInfo(0)...)
	answered := data(sendDataIndication, 1003, share(demandActive)...)
	pass(t, l.client, l.server, sent)
	pass(t, l.server, l.client, answered)
	// Dropped, and answered by the relay: neither passes, so neither is recorded.
	_, err := l.client.Write(data(sendDataRequest, 0xff00, 2))
	require.NoError(t, err)
	_, err = l.client.Write(join(0xff00))
	require.NoError(t, err)
	_, err = io.ReadFull(l.client, make([]byte, 15))
	require.NoError(t, err)
	require.NoError(t, l.client.Close())
	require.NoError(t, <-l.done)

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []captured{{true, string(sent)}, {false, string(answered)}}, got)
}

func TestRunCaptured_FailureEndsTheConnection(t *testing.T) {
	t.Parallel()
	for name, fromClient := range map[string]bool{"from the client": true, "from the server": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := startCaptured(t, func(bool, []byte) error { return errors.New("CANARY") })
			from, to, pdu := l.client, l.server, data(sendDataRequest, 1003, clientInfo(0)...)
			if !fromClient {
				from, to, pdu = l.server, l.client, data(sendDataIndication, 1003, share(demandActive)...)
			}
			_, err := from.Write(pdu)
			require.NoError(t, err)
			// Nothing of the packet arrives, and the leg is closed.
			n, err := to.Read(make([]byte, 64))
			assert.Zero(t, n)
			assert.ErrorIs(t, err, io.EOF)
			err = <-l.done
			assert.ErrorIs(t, err, ErrCapture)
			assert.NotContains(t, err.Error(), "CANARY")
		})
	}
}

func TestRunCaptured_NilCapture(t *testing.T) {
	t.Parallel()
	l := startCaptured(t, nil)
	assert.ErrorIs(t, <-l.done, ErrCapture)
	_, err := l.server.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
}
