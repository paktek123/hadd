// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"bytes"
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/observe"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh/injectauth"
	"github.com/paktek123/hadd/internal/daemon/worker/recording/scratch"
	"github.com/paktek123/hadd/internal/masking"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

type countingFactory struct{ wraps atomic.Int32 }

func (f *countingFactory) Wrap(_ context.Context, _ Authorization, inner Upstream) (Upstream, error) {
	f.wraps.Add(1)
	return inner, nil
}

func recDecoder(t *testing.T, addr string, key ssh.Signer, hk ssh.Signer, rec bool) InputDecoder {
	return func(context.Context, proxy.DecryptFn, *anypb.Any) (SessionConfig, []HandleOption, error) {
		return SessionConfig{
			Authorization:    okAuth(),
			ClientHostKey:    key,
			UpstreamAddr:     addr,
			Credential:       injectauth.Input{Username: testUpstreamUser, Password: testUpstreamPass},
			HostKeys:         pinned(hk),
			RecordingEnabled: rec,
		}, nil, nil
	}
}

func TestHandler_RecordingEnabledWithoutFactoryIsRefused(t *testing.T) {
	ctx := context.Background()
	InstallRecordingFactory(nil)
	pt := newPasswordTarget(t)
	withDecoder(t, recDecoder(t, pt.addr, newSigner(t), pt.hostKey, true))
	pb, err := anypb.New(&emptypb.Empty{})
	require.NoError(t, err)
	c1, c2 := net.Pipe()
	defer c1.Close()
	fn, err := registered(t)(ctx, ctx, nil, c2, nil, okAuth().ConnectionId, pb, nil)
	require.Error(t, err)
	assert.Nil(t, fn)
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, rerr := c1.Read(make([]byte, 1))
	assert.Zero(t, n)
	assert.Error(t, rerr)
	assert.Zero(t, pt.authTrys.Load(), "upstream must never be dialled")
}

func TestHandler_RecordingEnabledUsesFactory(t *testing.T) {
	ctx := context.Background()
	f := &countingFactory{}
	InstallRecordingFactory(f)
	t.Cleanup(func() { InstallRecordingFactory(nil) })
	em := &masking.RecordingEmitter{}
	InstallMaskingEmitter(em)
	t.Cleanup(func() { InstallMaskingEmitter(nil) })
	pt := newPasswordTarget(t)
	clientKey := newSigner(t)
	withDecoder(t, recDecoder(t, pt.addr, clientKey, pt.hostKey, true))
	pb, err := anypb.New(&emptypb.Empty{})
	require.NoError(t, err)

	c1, c2 := tcpPair(t)
	fn, err := registered(t)(ctx, ctx, nil, c2, testDialer(t, pt.addr), okAuth().ConnectionId, pb, nil, proxy.WithSessionPrincipalId("u_1234567890"))
	require.NoError(t, err)
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	sc, chans, reqs, err := ssh.NewClientConn(c1, "worker", &ssh.ClientConfig{
		User: "anyone", HostKeyCallback: ssh.FixedHostKey(clientKey.PublicKey()), Timeout: 5 * time.Second,
	})
	require.NoError(t, err)
	ssh.NewClient(sc, chans, reqs).Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return")
	}
	assert.EqualValues(t, 1, f.wraps.Load())
}

// A recorded session with no rule set reaches the recording factory through a
// masking upstream whose built-in detectors redact.
func TestHandler_RecordingWithoutRuleSetRedactsBuiltins(t *testing.T) {
	ctx := context.Background()
	var inner atomic.Pointer[maskingUpstream]
	InstallRecordingFactory(fnFactory(func(_ context.Context, _ Authorization, in Upstream) (Upstream, error) {
		if m, ok := in.(*maskingUpstream); ok {
			inner.Store(m)
		}
		return in, nil
	}))
	t.Cleanup(func() { InstallRecordingFactory(nil) })
	InstallMaskingEmitter(&masking.RecordingEmitter{})
	t.Cleanup(func() { InstallMaskingEmitter(nil) })
	pt := newPasswordTarget(t)
	clientKey := newSigner(t)
	withDecoder(t, recDecoder(t, pt.addr, clientKey, pt.hostKey, true))
	pb, err := anypb.New(&emptypb.Empty{})
	require.NoError(t, err)

	c1, c2 := tcpPair(t)
	fn, err := registered(t)(ctx, ctx, nil, c2, testDialer(t, pt.addr), okAuth().ConnectionId, pb, nil, proxy.WithSessionPrincipalId("u_1234567890"))
	require.NoError(t, err)
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	sc, chans, reqs, err := ssh.NewClientConn(c1, "worker", &ssh.ClientConfig{
		User: "anyone", HostKeyCallback: ssh.FixedHostKey(clientKey.PublicKey()), Timeout: 5 * time.Second,
	})
	require.NoError(t, err)
	ssh.NewClient(sc, chans, reqs).Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return")
	}

	m := inner.Load()
	require.NotNil(t, m, "the recording factory must wrap a masking upstream")
	var buf bytes.Buffer
	r, err := m.policy.NewRedactor(&buf)
	require.NoError(t, err)
	_, err = r.Write([]byte("key " + canaryKey + " end"))
	require.NoError(t, err)
	require.NoError(t, r.Close())
	assert.NotContains(t, buf.String(), canaryKey)
	assert.Contains(t, buf.String(), "[REDACTED:")
}

// A recorded session with no rule set is still masked with the built-ins, so
// it is refused when masking cannot be audited.
func TestHandler_RecordingRequiresBuiltinMasking(t *testing.T) {
	ctx := context.Background()
	f := &countingFactory{}
	InstallRecordingFactory(f)
	t.Cleanup(func() { InstallRecordingFactory(nil) })
	InstallMaskingEmitter(nil)
	pt := newPasswordTarget(t)
	withDecoder(t, recDecoder(t, pt.addr, newSigner(t), pt.hostKey, true))
	pb, err := anypb.New(&emptypb.Empty{})
	require.NoError(t, err)
	c1, c2 := net.Pipe()
	defer c1.Close()
	fn, err := registered(t)(ctx, ctx, nil, c2, testDialer(t, pt.addr), okAuth().ConnectionId, pb, nil, proxy.WithSessionPrincipalId("u_1234567890"))
	require.Error(t, err)
	assert.Nil(t, fn)
	assert.Zero(t, pt.authTrys.Load(), "upstream must never be dialled")
}

func TestHandler_RecordingDisabledIgnoresFactory(t *testing.T) {
	ctx := context.Background()
	f := &countingFactory{}
	InstallRecordingFactory(f)
	t.Cleanup(func() { InstallRecordingFactory(nil) })
	pt := newPasswordTarget(t)
	clientKey := newSigner(t)
	withDecoder(t, recDecoder(t, pt.addr, clientKey, pt.hostKey, false))
	pb, err := anypb.New(&emptypb.Empty{})
	require.NoError(t, err)
	c1, c2 := tcpPair(t)
	fn, err := registered(t)(ctx, ctx, nil, c2, testDialer(t, pt.addr), okAuth().ConnectionId, pb, nil)
	require.NoError(t, err)
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	sc, chans, reqs, err := ssh.NewClientConn(c1, "worker", &ssh.ClientConfig{
		User: "anyone", HostKeyCallback: ssh.FixedHostKey(clientKey.PublicKey()), Timeout: 5 * time.Second,
	})
	require.NoError(t, err)
	ssh.NewClient(sc, chans, reqs).Close()
	<-done
	assert.Zero(t, f.wraps.Load())
}

func TestRecoverScratch(t *testing.T) {
	_, err := RecoverScratch(context.Background(), nil)
	require.Error(t, err)
	s, err := scratch.New(t.TempDir(), 1<<20)
	require.NoError(t, err)
	orphans, err := RecoverScratch(context.Background(), s)
	require.NoError(t, err)
	assert.Empty(t, orphans)
}

// The handler presents the key whose public half the client was sent, not the
// one the decoder made.
func TestHandler_PresentsTheSentHostKey(t *testing.T) {
	ctx := context.Background()
	pt := newPasswordTarget(t)
	decoded, sent := newSigner(t), newSigner(t)
	withDecoder(t, recDecoder(t, pt.addr, decoded, pt.hostKey, false))
	pb, err := anypb.New(&emptypb.Empty{})
	require.NoError(t, err)

	c1, c2 := tcpPair(t)
	fn, err := registered(t)(ctx, ctx, nil, c2, testDialer(t, pt.addr), okAuth().ConnectionId, pb, nil, proxy.WithSshClientHostKey(sent))
	require.NoError(t, err)
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	sc, chans, reqs, err := ssh.NewClientConn(c1, "worker", &ssh.ClientConfig{
		User: "anyone", HostKeyCallback: ssh.FixedHostKey(sent.PublicKey()), Timeout: 5 * time.Second,
	})
	require.NoError(t, err)
	ssh.NewClient(sc, chans, reqs).Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return")
	}
}

// Only a recorded session is offered to observers.
func TestHandler_OnlyRecordedSessionsCanBeObserved(t *testing.T) {
	for name, recorded := range map[string]bool{"recorded": true, "not recorded": false} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			InstallRecordingFactory(&countingFactory{})
			t.Cleanup(func() { InstallRecordingFactory(nil) })
			InstallMaskingEmitter(&masking.RecordingEmitter{})
			t.Cleanup(func() { InstallMaskingEmitter(nil) })
			pt := newPasswordTarget(t)
			clientKey := newSigner(t)
			withDecoder(t, recDecoder(t, pt.addr, clientKey, pt.hostKey, recorded))
			pb, err := anypb.New(&emptypb.Empty{})
			require.NoError(t, err)

			var reg observe.Registry
			c1, c2 := tcpPair(t)
			fn, err := registered(t)(ctx, ctx, nil, c2, testDialer(t, pt.addr), okAuth().ConnectionId, pb, nil,
				proxy.WithSessionPrincipalId("u_1234567890"), proxy.WithObservers(&reg))
			require.NoError(t, err)
			done := make(chan struct{})
			go func() { fn(); close(done) }()
			sc, chans, reqs, err := ssh.NewClientConn(c1, "worker", &ssh.ClientConfig{
				User: "anyone", HostKeyCallback: ssh.FixedHostKey(clientKey.PublicKey()), Timeout: 5 * time.Second,
			})
			require.NoError(t, err)
			client := ssh.NewClient(sc, chans, reqs)
			// A round trip, so that the handler is past joining the registry.
			_, _, err = client.SendRequest("keepalive@openssh.com", true, nil)
			require.NoError(t, err)
			_, live := reg.Lookup(okAuth().SessionId)
			assert.Equal(t, recorded, live)
			require.NoError(t, client.Close())
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("handler did not return")
			}
			_, live = reg.Lookup(okAuth().SessionId)
			assert.False(t, live)
		})
	}
}
