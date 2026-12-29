// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/db/timestamp"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestSshSessionTargetSource(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	stored, err := target.New(ctx, ssh.Subtype, "p_1234567890", target.WithName("n"))
	require.NoError(t, err)
	lookup := func(context.Context, string) (target.Target, error) { return stored, nil }
	good := &session.Session{PublicId: "s_1", TargetId: "tssh_1", Endpoint: "tcp://example.com:22"}

	got, _, addr, _, err := sshSessionTargetSource(good, lookup)(ctx, "s_1")
	require.NoError(t, err)
	assert.Equal(t, stored, got)
	assert.Equal(t, "example.com:22", addr)

	for name, tc := range map[string]struct {
		sess *session.Session
		id   string
	}{
		"nil session":   {nil, "s_1"},
		"other session": {good, "s_2"},
		"no target":     {&session.Session{PublicId: "s_1", Endpoint: "tcp://example.com:22"}, "s_1"},
		"no endpoint":   {&session.Session{PublicId: "s_1", TargetId: "tssh_1"}, "s_1"},
	} {
		_, _, _, _, err := sshSessionTargetSource(tc.sess, lookup)(ctx, tc.id)
		assert.ErrorIs(t, err, errSshSessionTarget, name)
	}
}

// A tcp session gets the explicit plain-relay input. An ssh session with no
// usable target repository, an rdp session whose credentials cannot be read, and
// a missing session, are refused.
func TestProtocolContextFor(t *testing.T) {
	t.Parallel()
	req := &pbs.AuthorizeConnectionRequest{SessionId: "s_1"}
	sshSess := &session.Session{PublicId: "s_1", TargetId: "tssh_1", Endpoint: "tcp://example.com:22"}
	call := func(ws *workerServiceServer, sess *session.Session) (*anypb.Any, error) {
		return ws.protocolContextFor(sess)(context.Background(), nil, nil, nil, req, nil, "sc_1", nil)
	}

	for _, id := range []string{"ttcp_1"} {
		pc, err := call(&workerServiceServer{}, &session.Session{PublicId: "s_1", TargetId: id})
		require.NoError(t, err, id)
		require.NotNil(t, pc, id)
		assert.True(t, pc.MessageIs(&pbs.PlainRelaySessionInput{}), id)
	}

	failing := &workerServiceServer{targetRepoFn: func(...target.Option) (*target.Repository, error) {
		return nil, errors.New("canary-secret")
	}}
	for name, tc := range map[string]struct {
		ws   *workerServiceServer
		sess *session.Session
	}{
		"no repository":                  {&workerServiceServer{}, sshSess},
		"factory error":                  {failing, sshSess},
		"nil session":                    {&workerServiceServer{}, nil},
		"rdp without session repository": {&workerServiceServer{}, &session.Session{PublicId: "s_1", TargetId: "trdp_1"}},
	} {
		pc, err := call(tc.ws, tc.sess)
		require.Error(t, err, name)
		assert.Nil(t, pc, name)
		assert.NotContains(t, err.Error(), "canary-secret", name)
	}
}

func TestSshSessionProtocolContext(t *testing.T) {
	t.Parallel()
	req := &pbs.AuthorizeConnectionRequest{SessionId: "s_1"}
	call := func(snapshot string, tg target.Target, lookupErr error) (*anypb.Any, error) {
		sess := &session.Session{
			PublicId: "s_1", TargetId: "tssh_1234567890", Endpoint: "tcp://example.com:22",
			ExpirationTime:       &timestamp.Timestamp{Timestamp: timestamppb.New(time.Now().Add(time.Hour))},
			SshHostKeyPolicyKeys: snapshot,
		}
		return sshSessionProtocolContext(sess, func(context.Context, string) (target.Target, error) {
			return tg, lookupErr
		})(context.Background(), nil, nil, nil, req, nil, "sc_1234567890", nil)
	}

	atAuthorize, edited := fakeHostKey(t), fakeHostKey(t)
	require.NotEqual(t, atAuthorize, edited)
	// The target was edited after the session was authorized: the session
	// keeps the policy it was authorized with.
	for _, onTarget := range []string{edited, ""} {
		pc, err := call(atAuthorize, lookupTarget(true, onTarget), nil)
		require.NoError(t, err, "recording with a host key policy")
		in := &pbs.SshSessionInput{}
		require.NoError(t, pc.UnmarshalTo(in))
		assert.Equal(t, []string{atAuthorize}, in.GetPinnedHostKeys())
	}

	pc, err := call("", lookupTarget(false, ""), nil)
	require.NoError(t, err)
	require.NotNil(t, pc)
	assert.True(t, pc.MessageIs(&pbs.PlainRelaySessionInput{}), "features off is an explicit plain relay")

	pc, err = call("", lookupTarget(true, edited), nil)
	require.Error(t, err, "a policy added after authorization does not apply")
	assert.Nil(t, pc)

	pc, err = call("", nil, errors.New("canary-secret"))
	require.Error(t, err)
	assert.Nil(t, pc)
	assert.NotContains(t, err.Error(), "canary-secret")
}
