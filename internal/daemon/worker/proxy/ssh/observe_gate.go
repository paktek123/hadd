// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"io"
	"sync/atomic"

	"golang.org/x/crypto/ssh"
)

// terminalGate passes the output of one channel to the observers only while the
// channel serves a terminal: a shell, or a command run with a pty. A session
// channel also carries sftp, scp and other file transfers, and those bytes are
// not shown to the user, so observers do not get them either.
//
// forward is called from one goroutine; Write may be called from others.
type terminalGate struct {
	tee     io.Writer
	open    atomic.Bool
	pty     bool
	started bool
}

func (g *terminalGate) Write(p []byte) (int, error) {
	if g.open.Load() {
		return g.tee.Write(p)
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
		}
	case "shell", "exec", "subsystem":
		// A channel runs one program (RFC 4254, section 6.5). A second one is
		// refused here, so that it can not ride on a gate the first opened.
		if g.started {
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
	}
	if r.WantReply {
		_ = r.Reply(ok && err == nil, nil)
	}
}
