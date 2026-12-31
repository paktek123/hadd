// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessiongate

import (
	"errors"
	"fmt"
	"testing"

	"github.com/paktek123/hadd/internal/runbook"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

type sent struct {
	name    string
	payload []byte
}

type target struct {
	refuse string
	sent   []sent
}

func (t *target) SendRequest(name string, wantReply bool, payload []byte) (bool, error) {
	if !wantReply {
		return false, errors.New("reply not requested")
	}
	t.sent = append(t.sent, sent{name, payload})
	return name != t.refuse, nil
}

func invocation() *runbook.Invocation {
	return &runbook.Invocation{Script: []byte("echo \"$RB_HOST\"\n"), Env: []string{"RB_HOST=canary=1"}}
}

func exec(command string) []byte { return ssh.Marshal(struct{ Command string }{command}) }

func open(t *testing.T) *Gate {
	t.Helper()
	g, err := New("appr_1", invocation())
	require.NoError(t, err)
	require.NoError(t, g.Channel("session"))
	return g
}

func TestRunSendsOnlyTheApprovedInvocation(t *testing.T) {
	g, tg := open(t), &target{}
	require.NoError(t, g.Run("exec", exec(Command), tg))
	require.Equal(t, []sent{
		{"env", ssh.Marshal(struct{ Name, Value string }{"RB_HOST", "canary=1"})},
		{"exec", exec("echo \"$RB_HOST\"\n")},
	}, tg.sent)
	require.ErrorIs(t, g.Run("exec", exec(Command), tg), ErrRefused)
	require.Len(t, tg.sent, 2)
	for _, s := range []string{fmt.Sprintf("%v %+v %#v %s", g, g, g, g)} {
		require.NotContains(t, s, "canary")
		require.NotContains(t, s, "echo")
	}
}

func TestRefusesEverythingElse(t *testing.T) {
	g := open(t)
	for _, ch := range []string{"session", "direct-tcpip", "forwarded-tcpip", "x11", "auth-agent@openssh.com", ""} {
		require.ErrorIs(t, g.Channel(ch), ErrRefused, ch)
	}
	require.ErrorIs(t, g.GlobalRequest("tcpip-forward"), ErrRefused)
	tg := &target{}
	for _, r := range []struct {
		typ     string
		payload []byte
	}{
		{"shell", nil},
		{"pty-req", nil},
		{"subsystem", ssh.Marshal(struct{ Name string }{"sftp"})},
		{"env", ssh.Marshal(struct{ Name, Value string }{"PATH", "/x"})},
		{"auth-agent-req@openssh.com", nil},
		{"exec", exec("id")},
		{"exec", exec(Command + " ; id")},
		{"exec", append(exec(Command), 'x')},
		{"exec", nil},
	} {
		require.ErrorIs(t, g.Run(r.typ, r.payload, tg), ErrRefused, r.typ)
	}
	require.Empty(t, tg.sent)

	unopened, err := New("appr_1", invocation())
	require.NoError(t, err)
	require.ErrorIs(t, unopened.Run("exec", exec(Command), tg), ErrRefused)
	require.ErrorIs(t, (&Gate{}).Channel("session"), ErrRefused)
	require.Empty(t, tg.sent)
}

func TestTargetRefusingAParameterStopsTheRun(t *testing.T) {
	g, tg := open(t), &target{refuse: "env"}
	require.ErrorIs(t, g.Run("exec", exec(Command), tg), ErrTarget)
	require.Len(t, tg.sent, 1)
	require.ErrorIs(t, g.Run("exec", exec(Command), &target{}), ErrRefused)

	g = open(t)
	require.ErrorIs(t, g.Run("exec", exec(Command), &target{refuse: "exec"}), ErrTarget)
}

func TestNewRefuses(t *testing.T) {
	for name, inv := range map[string]*runbook.Invocation{
		"nil":            nil,
		"no script":      {},
		"args":           {Script: []byte("x"), Args: []string{"a"}},
		"nul":            {Script: []byte("a\x00b")},
		"other variable": {Script: []byte("x"), Env: []string{"PATH=/x"}},
		"no value":       {Script: []byte("x"), Env: []string{"RB_A"}},
		"twice":          {Script: []byte("x"), Env: []string{"RB_A=1", "RB_A=2"}},
	} {
		_, err := New("appr_1", inv)
		require.ErrorIs(t, err, ErrInvocation, name)
	}
	_, err := New("", invocation())
	require.ErrorIs(t, err, ErrInvocation)
}

func TestOutcome(t *testing.T) {
	status := func(n uint32) []byte { return ssh.Marshal(struct{ Status uint32 }{n}) }

	g := open(t)
	require.Equal(t, runbook.OutcomeNotRun, g.Outcome(), "never asked for")

	for name, c := range map[string]struct {
		refuse, request string
		payload         []byte
		want            runbook.Outcome
	}{
		"exit 0":            {request: "exit-status", payload: status(0), want: runbook.OutcomeSuccess},
		"exit 3":            {request: "exit-status", payload: status(3), want: runbook.OutcomeFailure},
		"signal":            {request: "exit-signal", want: runbook.OutcomeFailure},
		"no status":         {want: runbook.OutcomeUnknown},
		"unreadable status": {request: "exit-status", payload: []byte{1}, want: runbook.OutcomeUnknown},
		"parameter refused": {refuse: "env", want: runbook.OutcomeNotRun},
		"script refused":    {refuse: "exec", want: runbook.OutcomeNotRun},
	} {
		g := open(t)
		_ = g.Run("exec", exec(Command), &target{refuse: c.refuse})
		g.TargetRequest(c.request, c.payload)
		require.Equal(t, c.want, g.Outcome(), name)
	}

	// The first status stands.
	g = open(t)
	require.NoError(t, g.Run("exec", exec(Command), &target{}))
	g.TargetRequest("exit-status", status(1))
	g.TargetRequest("exit-status", status(0))
	require.Equal(t, runbook.OutcomeFailure, g.Outcome())
}
