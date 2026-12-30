// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"time"

	"github.com/coder/websocket"
	"github.com/paktek123/hadd/internal/daemon/worker/session"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
)

// heldCheck is how often a held connection looks whether its session ended.
const heldCheck = time.Second

var errSessionEnded = errors.New("moderation: the session ended")

// heldConn is the connection of a client that was held for a moderator. It is
// read through a pipe, since it was already being read, to see the client
// leave, before anything wanted its data.
type heldConn struct {
	net.Conn
	r *io.PipeReader
}

func (c *heldConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *heldConn) Close() error {
	_ = c.r.Close()
	return c.Conn.Close()
}

// mayProxy says whether a client with this token could be served by the
// session as it is now: it holds the token the session was activated with, or
// the session is still to be activated.
func mayProxy(sess session.Session, tofu string) bool {
	if have := sess.GetTofuToken(); have != "" {
		return subtle.ConstantTimeCompare([]byte(have), []byte(tofu)) == 1
	}
	return sess.GetStatus() == pbs.SESSIONSTATUS_SESSIONSTATUS_PENDING
}

// awaitModerator holds a client's connection until a moderator of the session
// is attached. It fails when the client gives up, or the session is canceled
// or expires. The returned connection is what the client is read and written
// with from then on, and must be closed.
func (w *Worker) awaitModerator(connCtx context.Context, conn *websocket.Conn, sess session.Session) (net.Conn, error) {
	nc := websocket.NetConn(connCtx, conn, websocket.MessageBinary)
	r, pw := io.Pipe()
	held := &heldConn{Conn: nc, r: r}
	ctx, cancel := context.WithDeadline(connCtx, sess.GetExpiration())
	defer cancel()
	// A client sends nothing until it has the handshake result, so this read
	// ends the wait when the client is gone.
	go func() {
		_, err := io.Copy(pw, nc)
		_ = pw.CloseWithError(err)
		cancel()
	}()
	go func() {
		tick := time.NewTicker(heldCheck)
		defer tick.Stop()
		for {
			switch sess.GetStatus() {
			case pbs.SESSIONSTATUS_SESSIONSTATUS_CANCELING, pbs.SESSIONSTATUS_SESSIONSTATUS_TERMINATED:
				cancel()
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	if err := w.observers.AwaitModerator(ctx, sess.GetId()); err != nil {
		_ = r.Close()
		switch sess.GetStatus() {
		case pbs.SESSIONSTATUS_SESSIONSTATUS_CANCELING, pbs.SESSIONSTATUS_SESSIONSTATUS_TERMINATED:
			err = errSessionEnded
		}
		return nil, err
	}
	return held, nil
}
