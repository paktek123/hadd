// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestBlockRegistrySharesPerSession(t *testing.T) {
	now := time.Unix(1000, 0)
	r := &blockRegistry{now: func() time.Time { return now }}
	fresh := func() *guardrails.BlockCounter {
		c, err := guardrails.NewBlockCounter(2)
		require.NoError(t, err)
		return c
	}
	until := now.Add(time.Hour)
	first := r.get("s_1", fresh(), until)
	first.Record()
	assert.Same(t, first, r.get("s_1", fresh(), until), "a reconnect keeps the count")
	assert.NotSame(t, first, r.get("s_2", fresh(), until))

	now = until.Add(time.Second)
	assert.NotSame(t, first, r.get("s_1", fresh(), now.Add(time.Hour)), "expired entries are dropped")
}

func resetSessionBlocks(t *testing.T) {
	t.Helper()
	old := sessionBlocks
	sessionBlocks = &blockRegistry{}
	t.Cleanup(func() { sessionBlocks = old })
}

func TestStartGuardrails_SharedLimit(t *testing.T) {
	resetSessionBlocks(t)
	cfg := &guardrailConfig{
		compiled: guardRules(t), emitter: &guardrails.RecordingEmitter{}, principalId: "u_1",
		blockLimit: 1, sharedUntil: time.Now().Add(time.Hour),
	}
	up, err := startGuardrails(context.Background(), cfg, "s_limit", nil)
	require.NoError(t, err)
	up.(*guardUpstream).counter.Record()

	_, err = startGuardrails(context.Background(), cfg, "s_limit", nil)
	assert.ErrorIs(t, err, errGuardrails, "the same session stays terminated")
	_, err = startGuardrails(context.Background(), cfg, "s_other", nil)
	assert.NoError(t, err, "another session has its own counter")
}

func TestWithSessionBlockCount_FailsClosed(t *testing.T) {
	until := time.Now().Add(time.Hour)
	var o handleOptions
	withSessionBlockCount(until)(&o)
	assert.False(t, o.applyBlockSharing(), "no guardrails to apply it to")

	WithGuardrails(guardRules(t), &guardrails.RecordingEmitter{})(&o)
	require.True(t, o.applyBlockSharing(), "option order does not matter")
	assert.Equal(t, until, o.guardrails.sharedUntil)

	var none handleOptions
	withSessionBlockCount(time.Time{})(&none)
	WithGuardrails(guardRules(t), &guardrails.RecordingEmitter{})(&none)
	assert.False(t, none.applyBlockSharing(), "zero expiry")
}

// A second connection of a session that reached the limit is refused by the
// registered handler.
func TestHandler_BlockLimitSurvivesReconnect(t *testing.T) {
	ctx := context.Background()
	resetSessionBlocks(t)
	InstallGuardrailsEmitter(&guardrails.RecordingEmitter{})
	t.Cleanup(func() { InstallGuardrailsEmitter(nil) })
	pt := newPasswordTarget(t)
	clientKey := newSigner(t)
	gi := goodGuardrailsInput()
	gi.BlockLimit = 1
	withDecoder(t, grDecoder(pt.addr, clientKey, pt.hostKey, gi))
	pb, err := anypb.New(&emptypb.Empty{})
	require.NoError(t, err)

	connect := func() (*ssh.Client, chan struct{}, error) {
		c1, c2 := tcpPair(t)
		t.Cleanup(func() { c1.Close() })
		var fn proxy.ProxyConnFn
		fn, err := registered(t)(ctx, ctx, nil, c2, testDialer(t, pt.addr), okAuth().ConnectionId, pb, nil)
		require.NoError(t, err)
		done := make(chan struct{})
		go func() { fn(); close(done) }()
		sc, chans, reqs, err := ssh.NewClientConn(c1, "worker", &ssh.ClientConfig{
			User: "anyone", HostKeyCallback: ssh.FixedHostKey(clientKey.PublicKey()), Timeout: 5 * time.Second,
		})
		if err != nil {
			return nil, done, err
		}
		return ssh.NewClient(sc, chans, reqs), done, nil
	}
	wait := func(done chan struct{}) {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("handler did not return")
		}
	}

	client, done, err := connect()
	require.NoError(t, err)
	sess, err := client.NewSession()
	require.NoError(t, err)
	ok, _ := sess.SendRequest("exec", true, execPayload("rm -rf /"))
	assert.False(t, ok)
	client.Close()
	wait(done)
	dials := pt.authTrys.Load()

	_, done, err = connect()
	assert.Error(t, err, "the reconnect is refused")
	wait(done)
	assert.Equal(t, dials, pt.authTrys.Load(), "the target is not dialled again")
}
