// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/bsr"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/runbook"
	"github.com/paktek123/hadd/internal/runbook/sessiongate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

const (
	runbookScript = "echo \"$RB_NAME\""
	runbookValue  = "RB_NAME=CANARY-value-77"
)

// runbookTarget is an ssh server that records what reaches it. The script of
// an exec request is answered once its input has ended.
type runbookTarget struct {
	addr      string
	hostKey   ssh.Signer
	rejectEnv bool

	mu    sync.Mutex
	reqs  []string
	input []byte
}

func (rt *runbookTarget) seen() []string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return append([]string(nil), rt.reqs...)
}

func (rt *runbookTarget) stdin() string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return string(rt.input)
}

func newRunbookTarget(t *testing.T, rejectEnv bool) *runbookTarget {
	t.Helper()
	rt := &runbookTarget{hostKey: newSigner(t), rejectEnv: rejectEnv}
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(rt.hostKey)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	rt.addr = l.Addr().String()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					c.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, creqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go rt.serve(ch, creqs)
				}
			}()
		}
	}()
	return rt
}

func (rt *runbookTarget) serve(ch ssh.Channel, reqs <-chan *ssh.Request) {
	for r := range reqs {
		var one struct{ A string }
		var two struct{ A, B string }
		rec := r.Type
		switch r.Type {
		case "env":
			_ = ssh.Unmarshal(r.Payload, &two)
			rec += " " + two.A + "=" + two.B
		case "exec":
			_ = ssh.Unmarshal(r.Payload, &one)
			rec += " " + one.A
		}
		rt.mu.Lock()
		rt.reqs = append(rt.reqs, rec)
		rt.mu.Unlock()
		_ = r.Reply(!(rt.rejectEnv && r.Type == "env"), nil)
		if r.Type == "exec" {
			go func() {
				in, _ := io.ReadAll(ch)
				rt.mu.Lock()
				rt.input = in
				rt.mu.Unlock()
				_, _ = ch.Write([]byte("ran\n"))
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				_ = ch.Close()
			}()
		}
	}
}

func runbookCfg(t *testing.T, rt *runbookTarget, sessionId string) SessionConfig {
	t.Helper()
	gate, err := sessiongate.New("rbap_1234567890", &runbook.Invocation{Script: []byte(runbookScript), Env: []string{runbookValue}})
	require.NoError(t, err)
	cfg := recCfg(t, rt.addr, rt.hostKey, nil)
	cfg.Authorization.SessionId = sessionId
	cfg.Runbook = gate
	return cfg
}

// uniqueSession keeps repeated test runs from sharing a claim.
func uniqueSession() string { return "s_runbook_" + strconv.Itoa(int(runbookSessions.Add(1))) }

var runbookSessions atomic.Int32

var wantRun = []string{"env " + runbookValue, "exec " + runbookScript}

func TestRunbook_RunsOnlyTheApprovedInvocation(t *testing.T) {
	rt := newRunbookTarget(t, false)
	client, _ := startHandle(t, runbookCfg(t, rt, uniqueSession()))
	sess, err := client.NewSession()
	require.NoError(t, err)

	// Everything but the placeholder command is refused, and nothing of it
	// reaches the target.
	assert.Error(t, sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}))
	assert.Error(t, sess.Setenv("RB_NAME", "mine"))
	assert.Error(t, sess.Setenv("LC_ALL", "C"))
	for _, req := range []string{"shell", "subsystem", "exec"} {
		ok, err := sess.SendRequest(req, true, execPayload("id"))
		require.NoError(t, err)
		assert.False(t, ok, req)
	}
	assert.Empty(t, rt.seen())

	// A second channel is refused, as is forwarding.
	_, err = client.NewSession()
	assert.Error(t, err)
	_, err = client.Dial("tcp", "127.0.0.1:1")
	assert.Error(t, err)

	stdin, err := sess.StdinPipe()
	require.NoError(t, err)
	stdout, err := sess.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, sess.Start(sessiongate.Command))
	_, _ = stdin.Write([]byte("typed by the client\n"))
	out, err := io.ReadAll(stdout)
	require.NoError(t, err)
	assert.Equal(t, "ran\n", string(out))
	require.NoError(t, sess.Wait())

	assert.Equal(t, wantRun, rt.seen())
	assert.Empty(t, rt.stdin(), "client input must not reach the target")
}

func TestRunbook_OncePerSession(t *testing.T) {
	rt := newRunbookTarget(t, false)
	id := uniqueSession()
	run := func() error {
		client, _ := startHandle(t, runbookCfg(t, rt, id))
		sess, err := client.NewSession()
		if err != nil {
			return err
		}
		return sess.Run(sessiongate.Command)
	}
	require.NoError(t, run())
	assert.Error(t, run(), "another connection of the session must not run it again")
	assert.Equal(t, wantRun, rt.seen())
}

func TestRunbook_TargetRefusesVariable(t *testing.T) {
	rt := newRunbookTarget(t, true)
	client, _ := startHandle(t, runbookCfg(t, rt, uniqueSession()))
	sess, err := client.NewSession()
	require.NoError(t, err)
	assert.Error(t, sess.Run(sessiongate.Command))
	assert.Equal(t, []string{"env " + runbookValue}, rt.seen(), "the script must not be sent")
}

func TestRunbook_Guardrails(t *testing.T) {
	compile := func(t *testing.T, pattern string) *guardrails.Compiled {
		c, err := guardrails.Compile([]guardrails.Rule{{
			ID: "r_deny", Name: "deny", ScopeID: "o_1", Match: guardrails.Match{Kind: guardrails.MatchPrefix, Pattern: pattern},
			Action: guardrails.ActionDeny, Selectors: guardrails.Selectors{AllTargets: true}, Message: "blocked", Enabled: true,
		}}, guardrails.SessionInfo{TargetID: "tssh_1", ScopeIDs: []string{"o_1"}}, guardrails.Limits{})
		require.NoError(t, err)
		return c
	}
	for _, tt := range []struct {
		name, pattern string
		want          []string
		wantErr       bool
	}{
		{name: "allowed script keeps its parameters", pattern: "rm -rf", want: wantRun},
		{name: "blocked script is not sent", pattern: "echo", want: []string{"env " + runbookValue}, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rt := newRunbookTarget(t, false)
			client, _ := startHandle(t, runbookCfg(t, rt, uniqueSession()),
				WithGuardrails(compile(t, tt.pattern), &guardrails.RecordingEmitter{}, WithGuardrailPrincipalId("u_1")))
			sess, err := client.NewSession()
			require.NoError(t, err)
			err = sess.Run(sessiongate.Command)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, tt.want, rt.seen())
		})
	}
}

func TestDecodeSessionInput_Runbook(t *testing.T) {
	ctx := context.Background()
	in := validInput(t)
	invocation := &services.SshRunbookInvocation{
		SessionId: in.SessionId, ApprovalId: "rbap_1234567890",
		Script: []byte(runbookScript), Env: []string{runbookValue},
	}
	decrypt := func(plain proto.Message) func(context.Context, []byte, proto.Message) error {
		return func(_ context.Context, _ []byte, to proto.Message) error {
			proto.Merge(to, plain)
			return nil
		}
	}
	wrap := func(t *testing.T, m *services.SshRunbookSessionInput) *anypb.Any {
		a, err := anypb.New(m)
		require.NoError(t, err)
		return a
	}
	good := &services.SshRunbookSessionInput{Session: in, Invocation: []byte("encrypted")}

	cfg, _, err := DecodeSessionInput(ctx, decrypt(invocation), wrap(t, good))
	require.NoError(t, err)
	require.NotNil(t, cfg.Runbook)
	assert.Equal(t, "rbap_1234567890", cfg.Runbook.ApprovalId())
	assert.Equal(t, in.SessionId, cfg.Authorization.SessionId)

	with := func(f func(*services.SshRunbookInvocation)) *services.SshRunbookInvocation {
		c := proto.Clone(invocation).(*services.SshRunbookInvocation)
		f(c)
		return c
	}
	for name, bad := range map[string]*services.SshRunbookInvocation{
		"another session": with(func(i *services.SshRunbookInvocation) { i.SessionId = "s_other" }),
		"no approval":     with(func(i *services.SshRunbookInvocation) { i.ApprovalId = "" }),
		"no script":       with(func(i *services.SshRunbookInvocation) { i.Script = nil }),
		"other variable":  with(func(i *services.SshRunbookInvocation) { i.Env = []string{"PATH=/tmp"} }),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := DecodeSessionInput(ctx, decrypt(bad), wrap(t, good))
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "CANARY")
		})
	}
	_, _, err = DecodeSessionInput(ctx, nil, wrap(t, good))
	assert.Error(t, err, "no decrypt function")
	_, _, err = DecodeSessionInput(ctx, decrypt(invocation), wrap(t, &services.SshRunbookSessionInput{Session: in}))
	assert.Error(t, err, "a runbook input with no invocation is not an ordinary session")
	_, _, err = DecodeSessionInput(ctx, decrypt(invocation), wrap(t, &services.SshRunbookSessionInput{Invocation: []byte("x")}))
	assert.Error(t, err, "no session")
}

func TestRunbook_IsRecorded(t *testing.T) {
	rt := newRunbookTarget(t, false)
	h, _ := newRecHarness(t, 1<<24, 1<<22, nil)
	f := fnFactory(func(ctx context.Context, _ Authorization, inner Upstream) (Upstream, error) {
		return NewRecordingUpstream(ctx, inner, h.deps)
	})
	client, done := startHandle(t, runbookCfg(t, rt, uniqueSession()), WithRecordingFactory(f), WithRecordingRequired())
	sess, err := client.NewSession()
	require.NoError(t, err)
	stdin, err := sess.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, sess.Start(sessiongate.Command))
	_, _ = stdin.Write([]byte("typed by the client\n"))
	require.NoError(t, sess.Wait())
	require.NoError(t, client.Close())
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("HandleSession did not return")
	}

	got := readBack(t, h)
	assert.Subset(t, got.reqTypes[bsr.Inbound], []string{"env", "exec"})
	assert.Equal(t, "ran\n", string(got.data[bsr.Outbound]))
	assert.Empty(t, got.data[bsr.Inbound], "discarded client input is not recorded")
}
