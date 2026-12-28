// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package metric

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A client may send its first frame before the server has hijacked the
// connection, which leaves some or all of that frame in the server's read
// buffer. None of it may be lost. Sending the frame in the same write as the
// upgrade request puts it there every time.
func TestInstrumentWebsocketWrapper_KeepsBytesBufferedBeforeHijack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	type result struct {
		msg []byte
		err error
	}
	got := make(chan result, 1)
	srv := httptest.NewServer(InstrumentWebsocketWrapper(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			got <- result{err: err}
			return
		}
		defer func() { _ = conn.CloseNow() }()
		_, msg, err := conn.Read(ctx)
		got <- result{msg: msg, err: err}
	})))
	defer srv.Close()

	client, err := net.Dial("tcp", srv.Listener.Addr().String())
	require.NoError(t, err)
	defer client.Close()

	request := "GET / HTTP/1.1\r\n" +
		"Host: worker\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: websocket\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
	// A final binary frame of five bytes, masked with a zero key.
	frame := append([]byte{0x82, 0x85, 0, 0, 0, 0}, "hello"...)
	_, err = client.Write(append([]byte(request), frame...))
	require.NoError(t, err)

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)

	select {
	case r := <-got:
		require.NoError(t, r.err)
		assert.Equal(t, "hello", string(r.msg))
	case <-ctx.Done():
		t.Fatal("the server never read the frame")
	}
}
