// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

// Without a target repository, or for a session that is not ssh, the default
// hook is unchanged.
func TestProtocolContextForDefault(t *testing.T) {
	t.Parallel()
	ws := &workerServiceServer{}
	pc, err := ws.protocolContextFor(&session.Session{TargetId: "tssh_1"})(context.Background(), nil, nil, nil, nil, nil, "", nil)
	require.NoError(t, err)
	assert.Nil(t, pc)
}
