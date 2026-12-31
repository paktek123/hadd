// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	herrors "github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/runbook"
	"github.com/paktek123/hadd/internal/runbook/sessiongate"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/types/known/anypb"
)

// maxRunbookInvocationLength bounds the encrypted invocation: the script, the
// parameters and the overhead of encryption.
const maxRunbookInvocationLength = 2 * runbook.MaxScriptBytes

// decodeRunbookSessionInput decodes the ssh session input of a runbook run.
// Errors are fixed reasons: they never include the script or a value.
func decodeRunbookSessionInput(ctx context.Context, df proxy.DecryptFn, pb *anypb.Any) (SessionConfig, []HandleOption, error) {
	const op = "ssh.decodeRunbookSessionInput"
	fail := func(msg string) (SessionConfig, []HandleOption, error) {
		return SessionConfig{}, nil, herrors.New(ctx, herrors.InvalidParameter, op, msg)
	}
	in := &services.SshRunbookSessionInput{}
	if err := pb.UnmarshalTo(in); err != nil {
		return fail("ssh runbook session input is undecodable")
	}
	enc := in.GetInvocation()
	switch {
	case in.GetSession() == nil:
		return fail("ssh runbook session input has no session")
	case len(enc) == 0:
		return fail("ssh runbook session input has no invocation")
	case len(enc) > maxRunbookInvocationLength:
		return fail("ssh runbook session input invocation is too large")
	case df == nil:
		return fail("ssh runbook session input invocation cannot be decrypted: no decrypt function")
	}
	session, err := anypb.New(in.GetSession())
	if err != nil {
		return fail("ssh runbook session input has an invalid session")
	}
	cfg, opts, err := DecodeSessionInput(ctx, df, session)
	if err != nil {
		return SessionConfig{}, nil, herrors.Wrap(ctx, err, op)
	}
	inv := &services.SshRunbookInvocation{}
	defer func() { clear(inv.Script) }()
	if err := df(ctx, enc, inv); err != nil {
		return fail("ssh runbook session input invocation could not be decrypted")
	}
	// An invocation of another session is not accepted.
	if inv.GetSessionId() != cfg.Authorization.SessionId {
		return fail("ssh runbook invocation belongs to another session")
	}
	gate, err := sessiongate.New(inv.GetApprovalId(), &runbook.Invocation{Script: inv.GetScript(), Env: inv.GetEnv()})
	if err != nil {
		return fail("ssh runbook invocation is invalid")
	}
	cfg.Runbook = gate
	return cfg, opts, nil
}

// runbookVariable reports whether an env request sets a runbook parameter.
func runbookVariable(payload []byte) bool {
	var req struct{ Name, Value string }
	return ssh.Unmarshal(payload, &req) == nil && strings.HasPrefix(req.Name, runbook.EnvPrefix)
}

// allowedEnv reports whether an env request may pass a command check: a locale
// variable, or a runbook parameter on a runbook session.
func allowedEnv(payload []byte, runbookEnv bool) bool {
	return localeEnv(payload) || (runbookEnv && runbookVariable(payload))
}

// runbookClaims records the sessions that have started their run on this
// worker, so that another connection of the session cannot run it again. A
// claim is dropped only after its session has expired.
type runbookClaims struct {
	mu sync.Mutex
	m  map[string]time.Time
}

var sessionRunbooks = &runbookClaims{}

func (c *runbookClaims) claim(sessionId string, until time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for id, t := range c.m {
		if now.After(t) {
			delete(c.m, id)
		}
	}
	if _, ok := c.m[sessionId]; ok {
		return false
	}
	if c.m == nil {
		c.m = map[string]time.Time{}
	}
	c.m[sessionId] = until
	return true
}

// errRunbook is returned to the relay when a runbook session refuses a
// request or the target refuses the run.
var errRunbook = errors.New("ssh: not allowed on a runbook session")

// runbookUpstream restricts what reaches inner to the one run of its gate.
type runbookUpstream struct {
	inner     Upstream
	gate      *sessiongate.Gate
	sessionId string
	expiry    time.Time
}

func (u *runbookUpstream) Dial(ctx context.Context) (UpstreamConn, error) {
	c, err := u.inner.Dial(ctx)
	if err != nil {
		return nil, err
	}
	return &runbookConn{UpstreamConn: c, u: u}, nil
}

type runbookConn struct {
	UpstreamConn
	u *runbookUpstream
}

func (c *runbookConn) OpenChannel(name string, data []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	if len(data) != 0 || c.u.gate.Channel(name) != nil || !sessionRunbooks.claim(c.u.sessionId, c.u.expiry) {
		return nil, nil, &ssh.OpenChannelError{Reason: ssh.Prohibited, Message: "runbook session: one session channel only"}
	}
	ch, reqs, err := c.UpstreamConn.OpenChannel(name, nil)
	if err != nil {
		return nil, nil, err
	}
	return &runbookChannel{Channel: ch, gate: c.u.gate}, watchExit(c.u.gate, reqs), nil
}

// watchExit shows the gate each request of the target before passing it on.
func watchExit(gate *sessiongate.Gate, in <-chan *ssh.Request) <-chan *ssh.Request {
	out := make(chan *ssh.Request)
	go func() {
		defer close(out)
		for r := range in {
			gate.TargetRequest(r.Type, r.Payload)
			out <- r
		}
	}()
	return out
}

// RunbookReporter tells the controller how the run of a session ended.
type RunbookReporter interface {
	ReportRunbookResult(ctx context.Context, sessionId string, outcome runbook.Outcome) error
}

var (
	runbookReporterMu sync.RWMutex
	runbookReporter   RunbookReporter
)

// InstallRunbookReporter installs what the ssh handler reports runbook runs
// with. Passing nil uninstalls it.
func InstallRunbookReporter(r RunbookReporter) {
	runbookReporterMu.Lock()
	defer runbookReporterMu.Unlock()
	if isNilValue(r) {
		r = nil
	}
	runbookReporter = r
}

// runbookReportTimeout bounds how long the end of a connection waits for its
// report.
const runbookReportTimeout = 30 * time.Second

// reportRunbook reports how the run of gate ended. It runs even when ctx is
// cancelled: the run happened.
func reportRunbook(ctx context.Context, sessionId string, gate *sessiongate.Gate) {
	const op = "ssh.reportRunbook"
	runbookReporterMu.RLock()
	r := runbookReporter
	runbookReporterMu.RUnlock()
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), runbookReportTimeout)
	defer cancel()
	if r == nil || r.ReportRunbookResult(rctx, sessionId, gate.Outcome()) != nil {
		event.WriteError(rctx, op, errors.New("how a runbook run finished could not be reported"), event.WithInfo("session_id", sessionId))
	}
}

func (c *runbookConn) SendRequest(string, bool, []byte) (bool, []byte, error) {
	return false, nil, errRunbook
}

// runbookChannel is the client's view of the target channel. The client's
// requests go to the gate and its input goes nowhere.
type runbookChannel struct {
	ssh.Channel
	gate *sessiongate.Gate
}

// Write discards the client's input.
func (c *runbookChannel) Write(p []byte) (int, error) { return len(p), nil }

// CloseWrite does nothing: the client ending its input must not reach the
// target before the run has been sent.
func (c *runbookChannel) CloseWrite() error { return nil }

func (c *runbookChannel) SendRequest(name string, _ bool, payload []byte) (bool, error) {
	err := c.gate.Run(name, payload, c.Channel)
	switch {
	case errors.Is(err, sessiongate.ErrRefused):
		// The channel stays usable: clients send other requests first.
		return false, nil
	case err != nil:
		_ = c.Close()
		return false, errRunbook
	}
	// The script gets no input.
	_ = c.Channel.CloseWrite()
	return true, nil
}
