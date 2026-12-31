// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"io"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"
)

// watchedNotice tells the user of a session that someone started watching it.
const watchedNotice = "\r\n[hadd] Someone is now watching this session.\r\n"

// toldWriter is where observed output goes. See observe.Broadcaster.WriteTold.
type toldWriter interface {
	WriteTold(told uint64, p []byte) (joins uint64, ok bool)
}

// sizeWriter is told the size of the terminal that is observed.
type sizeWriter interface {
	SetSize(cols, rows uint32)
}

func (g *terminalGate) setSize(cols, rows uint32) {
	if s, ok := g.tee.(sizeWriter); ok {
		s.SetSize(cols, rows)
	}
}

// lockedWriter lets the notice share the error stream of a channel with the
// output of the target.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// terminalGate passes the output of one channel to the observers only while the
// channel serves a terminal: a shell, or a command run with a pty. A session
// channel also carries sftp, scp and other file transfers, and those bytes are
// not shown to the user, so observers do not get them either.
//
// forward is called from one goroutine; Write may be called from others.
type terminalGate struct {
	tee toldWriter
	// notice writes to the watched user's terminal.
	notice  io.Writer
	mu      sync.Mutex
	told    uint64 // guarded by mu
	open    atomic.Bool
	pty     bool
	started bool
	// terminalOnly refuses a program that would run without a terminal.
	terminalOnly bool
}

// Write never fails: observers must not be able to disturb the session. If the
// user can not be told that they are watched, the observers get nothing.
func (g *terminalGate) Write(p []byte) (int, error) {
	if !g.open.Load() {
		return len(p), nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for {
		joins, ok := g.tee.WriteTold(g.told, p)
		if ok {
			break
		}
		if _, err := io.WriteString(g.notice, watchedNotice); err != nil {
			break
		}
		g.told = joins
	}
	return len(p), nil
}

// forward sends an allowed client request to the target and notes what the
// target accepted. It asks for a reply even when the client did not, so that a
// client can not keep its shell from the observers by not asking for one.
func (g *terminalGate) forward(r *ssh.Request, out requester) {
	var ok bool
	var err error
	switch r.Type {
	case "pty-req":
		ok, err = out.SendRequest(r.Type, true, r.Payload)
		if ok && err == nil {
			g.pty = true
			var req struct {
				Term                      string
				Cols, Rows, Width, Height uint32
				Modes                     string
			}
			if ssh.Unmarshal(r.Payload, &req) == nil {
				g.setSize(req.Cols, req.Rows)
			}
		}
	case "shell", "exec", "subsystem":
		// A channel runs one program (RFC 4254, section 6.5). A second one is
		// refused here, so that it can not ride on a gate the first opened.
		if g.started {
			break
		}
		if g.terminalOnly && !g.pty {
			break
		}
		// Opened before sending: output can arrive before the reply is read,
		// and there is none before a program starts.
		g.open.Store(r.Type == "shell" || (r.Type == "exec" && g.pty))
		ok, err = out.SendRequest(r.Type, true, r.Payload)
		if ok && err == nil {
			g.started = true
		} else {
			g.open.Store(false)
		}
	default:
		ok, err = out.SendRequest(r.Type, r.WantReply, r.Payload)
		if r.Type == "window-change" && g.pty && err == nil {
			var req struct{ Cols, Rows, Width, Height uint32 }
			if ssh.Unmarshal(r.Payload, &req) == nil {
				g.setSize(req.Cols, req.Rows)
			}
		}
	}
	if r.WantReply {
		_ = r.Reply(ok && err == nil, nil)
	}
}
