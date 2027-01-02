// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package streamrec

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pair returns the two ends of one WebSocket connection.
func pair(t *testing.T, ctx context.Context) (dialed, accepted *websocket.Conn) {
	t.Helper()
	conns := make(chan *websocket.Conn, 1)
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			close(conns)
			return
		}
		conns <- c
		<-done
	}))
	t.Cleanup(func() { close(done); srv.Close() })
	dialed, res, err := websocket.Dial(ctx, srv.URL, nil)
	require.NoError(t, err)
	if res.Body != nil {
		require.NoError(t, res.Body.Close())
	}
	accepted = <-conns
	require.NotNil(t, accepted)
	t.Cleanup(func() { _ = dialed.CloseNow(); _ = accepted.CloseNow() })
	return dialed, accepted
}

// relay runs Relay between a fake kubectl and a fake API server.
func relay(t *testing.T, ctx context.Context) (kubectl, api *websocket.Conn, result chan error) {
	t.Helper()
	e := newEnv(t)
	s, err := New(ctx, e.rec, config(false))
	require.NoError(t, err)
	kubectl, fromClient := pair(t, ctx)
	toServer, api := pair(t, ctx)
	result = make(chan error, 1)
	go func() { result <- Relay(ctx, fromClient, toServer, s) }()
	return kubectl, api, result
}

func read(t *testing.T, ctx context.Context, c *websocket.Conn) []byte {
	t.Helper()
	_, b, err := c.Read(ctx)
	require.NoError(t, err)
	return b
}

func TestRelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	t.Run("messages both ways, then a normal close", func(t *testing.T) {
		kubectl, api, result := relay(t, ctx)
		require.NoError(t, kubectl.Write(ctx, websocket.MessageBinary, msg(chanStdin, "ls\n")))
		assert.Equal(t, msg(chanStdin, "ls\n"), read(t, ctx, api))
		require.NoError(t, api.Write(ctx, websocket.MessageBinary, msg(chanStdout, "out")))
		assert.Equal(t, msg(chanStdout, "out"), read(t, ctx, kubectl))

		go func() { _ = api.Close(websocket.StatusNormalClosure, "") }()
		_, _, err := kubectl.Read(ctx)
		assert.Equal(t, websocket.StatusNormalClosure, websocket.CloseStatus(err))
		assert.NoError(t, <-result)
	})

	t.Run("the client closing ends the stream", func(t *testing.T) {
		kubectl, api, result := relay(t, ctx)
		go func() { _ = kubectl.Close(websocket.StatusNormalClosure, "") }()
		_, _, err := api.Read(ctx)
		assert.Equal(t, websocket.StatusNormalClosure, websocket.CloseStatus(err))
		assert.NoError(t, <-result)
	})

	for name, send := range map[string]struct {
		kind websocket.MessageType
		body []byte
	}{
		"an unknown channel is not forwarded": {websocket.MessageBinary, msg(9, "x")},
		"a text message is not forwarded":     {websocket.MessageText, msg(chanStdin, "x")},
	} {
		t.Run(name, func(t *testing.T) {
			kubectl, api, result := relay(t, ctx)
			require.NoError(t, kubectl.Write(ctx, send.kind, send.body))
			go func() {
				_, _, err := kubectl.Read(ctx)
				assert.Error(t, err)
			}()
			_, _, err := api.Read(ctx)
			assert.Error(t, err, "nothing may reach the API server")
			assert.ErrorIs(t, <-result, ErrStream)
		})
	}
}
