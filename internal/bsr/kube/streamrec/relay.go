// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package streamrec

import (
	"context"
	"errors"

	"github.com/coder/websocket"
)

// ErrRelay is returned when a relayed stream ends because a connection failed.
var ErrRelay = errors.New("streamrec: a connection of the stream failed")

// Relay copies the messages of one exec or attach stream between the client's
// WebSocket and the API server's, through s, so that nothing is forwarded
// before it is recorded. It returns when either side closes or anything fails,
// after it has closed both connections and s.
//
// It returns nil when a side closed the stream normally, ErrStream when a
// message could not be read, recorded or masked (the caller must then end the
// session), and ErrRelay otherwise. Neither carries stream data.
func Relay(ctx context.Context, client, server *websocket.Conn, s *Stream) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	client.SetReadLimit(maxMessage)
	server.SetReadLimit(maxMessage)

	type end struct {
		fromServer bool
		err        error
	}
	ends := make(chan end, 2)
	pump := func(from, to *websocket.Conn, record func([]byte) ([][]byte, error), fromServer bool) {
		ends <- end{fromServer, func() error {
			for {
				kind, msg, err := from.Read(ctx)
				if err != nil {
					return err
				}
				// channel.k8s.io has binary messages only.
				if kind != websocket.MessageBinary {
					return ErrStream
				}
				out, err := record(msg)
				if err != nil {
					return err
				}
				if err := send(ctx, to, out); err != nil {
					return err
				}
			}
		}()}
	}
	go pump(client, server, s.Client, false)
	go pump(server, client, s.Server, true)

	first := <-ends
	result := closeError(first.err)
	// Held terminal output still goes to the client, unless recording failed.
	rest, err := s.Close()
	switch {
	case err != nil || errors.Is(first.err, ErrStream):
		result = ErrStream
		_ = client.Close(websocket.StatusPolicyViolation, "the stream cannot be recorded")
	case first.fromServer:
		if err := send(ctx, client, rest); err != nil && result == nil {
			result = ErrRelay
		}
		_ = client.Close(closeCode(first.err), "")
	default:
		_ = server.Close(closeCode(first.err), "")
	}
	cancel()
	_ = client.CloseNow()
	_ = server.CloseNow()
	<-ends
	return result
}

func send(ctx context.Context, to *websocket.Conn, messages [][]byte) error {
	for _, m := range messages {
		if err := to.Write(ctx, websocket.MessageBinary, m); err != nil {
			return err
		}
	}
	return nil
}

func normal(code websocket.StatusCode) bool {
	return code == websocket.StatusNormalClosure || code == websocket.StatusGoingAway || code == websocket.StatusNoStatusRcvd
}

func closeError(err error) error {
	switch {
	case errors.Is(err, ErrStream):
		return ErrStream
	case normal(websocket.CloseStatus(err)):
		return nil
	}
	return ErrRelay
}

// closeCode is the code to pass on to the other side. The codes that may not be
// sent are replaced.
func closeCode(err error) websocket.StatusCode {
	if normal(websocket.CloseStatus(err)) {
		return websocket.StatusNormalClosure
	}
	return websocket.StatusInternalError
}
