// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package sessiongate decides what an SSH session that carries a runbook run
// may do (docs/rfc/runbooks.md). The client opens one session channel and sends
// one exec request with the placeholder Command. The worker then sends the
// approved invocation, and nothing from the client, to the target. Everything
// else is refused.
//
// The worker's ssh handler uses it (internal/daemon/worker/proxy/ssh). No
// controller sends a runbook run yet. A handler that uses it must ask it about every channel, channel request and
// global request, must not forward client input, and must apply guardrails,
// masking and recording to the exec request as to any other.
package sessiongate

import (
	"errors"
	"regexp"
	"strings"
	"sync"

	"github.com/paktek123/hadd/internal/runbook"
	"golang.org/x/crypto/ssh"
)

// Command is the exec command a client sends to start the run. It is never
// sent to the target.
const Command = "hadd-runbook-run"

// Errors. None contains a command, a parameter or a script.
var (
	ErrInvocation = errors.New("sessiongate: invalid invocation")
	ErrRefused    = errors.New("sessiongate: not allowed on a runbook session")
	ErrTarget     = errors.New("sessiongate: the target refused the invocation")
)

var envName = regexp.MustCompile(`^` + runbook.EnvPrefix + `[A-Z0-9_]+$`)

// Sender sends a channel request to the target. ssh.Channel implements it.
type Sender interface {
	SendRequest(name string, wantReply bool, payload []byte) (bool, error)
}

type variable struct{ Name, Value string }

// Gate guards one session. It is safe for concurrent use. The zero value
// refuses everything.
type Gate struct {
	approvalId string
	script     string
	env        []variable

	mu      sync.Mutex
	opened  bool
	started bool
	// sent is set once the script may be running on the target.
	sent bool
	// exited is set once the target reported how the script ended.
	exited, succeeded bool
}

// New returns the gate for one approved run. It copies the invocation.
func New(approvalId string, inv *runbook.Invocation) (*Gate, error) {
	if approvalId == "" || inv == nil || len(inv.Script) == 0 || len(inv.Args) != 0 ||
		strings.IndexByte(string(inv.Script), 0) >= 0 {
		return nil, ErrInvocation
	}
	g := &Gate{approvalId: approvalId, script: string(inv.Script)}
	seen := map[string]bool{}
	for _, e := range inv.Env {
		name, value, ok := strings.Cut(e, "=")
		if !ok || !envName.MatchString(name) || seen[name] || strings.IndexByte(value, 0) >= 0 {
			return nil, ErrInvocation
		}
		seen[name] = true
		g.env = append(g.env, variable{name, value})
	}
	return g, nil
}

// ApprovalId returns the approval the run was released by.
func (g *Gate) ApprovalId() string { return g.approvalId }

// String prints the approval id only, never the script or a value.
func (g *Gate) String() string { return "sessiongate.Gate{" + g.approvalId + "}" }

// GoString implements fmt.GoStringer.
func (g *Gate) GoString() string { return g.String() }

// Channel allows the first session channel and nothing else.
func (g *Gate) Channel(channelType string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.script == "" || g.opened || channelType != "session" {
		return ErrRefused
	}
	g.opened = true
	return nil
}

// GlobalRequest refuses every global request, so nothing is forwarded.
func (g *Gate) GlobalRequest(string) error { return ErrRefused }

// Run handles a request the client sent on its session channel. It accepts only
// the first exec request for Command, and then sends the parameters and the
// script to the target. If the target refuses a parameter the script is not
// sent. Any attempt, accepted or not by the target, uses the gate up.
func (g *Gate) Run(requestType string, payload []byte, target Sender) error {
	if err := g.start(requestType, payload, target); err != nil {
		return err
	}
	for _, v := range g.env {
		if ok, err := target.SendRequest("env", true, ssh.Marshal(v)); err != nil || !ok {
			return ErrTarget
		}
	}
	ok, err := target.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{g.script}))
	// Without an answer the target may have started the script.
	if ok || err != nil {
		g.mu.Lock()
		g.sent = true
		g.mu.Unlock()
	}
	if err != nil || !ok {
		return ErrTarget
	}
	return nil
}

// TargetRequest looks at a request the target sent on the session channel, for
// how the script ended.
func (g *Gate) TargetRequest(requestType string, payload []byte) {
	var status struct{ Status uint32 }
	var succeeded bool
	switch requestType {
	case "exit-status":
		if ssh.Unmarshal(payload, &status) != nil {
			return
		}
		succeeded = status.Status == 0
	case "exit-signal":
	default:
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.exited {
		g.exited, g.succeeded = true, succeeded
	}
}

// Outcome is how the run ended, as far as the gate saw.
func (g *Gate) Outcome() runbook.Outcome {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.exited && g.succeeded:
		return runbook.OutcomeSuccess
	case g.exited:
		return runbook.OutcomeFailure
	// A status that arrives before the answer to exec has been read is kept
	// above; this is a script sent and never heard of again.
	case g.sent:
		return runbook.OutcomeUnknown
	}
	return runbook.OutcomeNotRun
}

func (g *Gate) start(requestType string, payload []byte, target Sender) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	var exec struct{ Command string }
	if !g.opened || g.started || target == nil || requestType != "exec" ||
		ssh.Unmarshal(payload, &exec) != nil || exec.Command != Command {
		return ErrRefused
	}
	g.started = true
	return nil
}
