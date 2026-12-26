// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"testing"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/kubernetes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKubernetesSessionLookup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	stored, err := target.New(ctx, kubernetes.Subtype, "p_1234567890", target.WithName("n"))
	require.NoError(t, err)
	lookup := func(context.Context, string) (target.Target, error) { return stored, nil }
	good := &session.Session{PublicId: "s_1", TargetId: "tkube_1", Endpoint: "kubernetes://example.com:6443"}

	info, found, err := (&kubernetesSessionLookup{sess: good, lookup: lookup}).LookupKubernetesTarget(ctx, "s_1")
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, "example.com:6443", info.UpstreamAddress)

	for name, tc := range map[string]struct {
		sess   *session.Session
		lookup func(context.Context, string) (target.Target, error)
		id     string
	}{
		"other session": {good, lookup, "s_2"},
		"no endpoint":   {&session.Session{PublicId: "s_1", TargetId: "tkube_1"}, lookup, "s_1"},
		"lookup error": {good, func(context.Context, string) (target.Target, error) {
			return nil, errors.New("canary-secret")
		}, "s_1"},
		"userinfo":   {&session.Session{PublicId: "s_1", TargetId: "tkube_1", Endpoint: "kubernetes://u:p@example.com:6443"}, lookup, "s_1"},
		"tcp scheme": {&session.Session{PublicId: "s_1", TargetId: "tkube_1", Endpoint: "tcp://example.com:6443"}, lookup, "s_1"},
		"bad scheme": {&session.Session{PublicId: "s_1", TargetId: "tkube_1", Endpoint: "http://example.com:6443"}, lookup, "s_1"},
		"nil target": {good, func(context.Context, string) (target.Target, error) { return nil, nil }, "s_1"},
	} {
		_, found, err := (&kubernetesSessionLookup{sess: tc.sess, lookup: tc.lookup}).LookupKubernetesTarget(ctx, tc.id)
		assert.ErrorIs(t, err, errKubernetesSessionTarget, name)
		assert.False(t, found, name)
	}

}

func TestKubernetesContextFor(t *testing.T) {
	t.Parallel()
	req := &pbs.AuthorizeConnectionRequest{SessionId: "s_1"}
	kube := &session.Session{PublicId: "s_1", TargetId: "tkube_1", Endpoint: "kubernetes://example.com:6443"}
	failing := &workerServiceServer{kubernetesTargetRepoFn: func(...target.Option) (*target.Repository, error) {
		return nil, errors.New("canary-secret")
	}}

	assert.Nil(t, (&workerServiceServer{}).kubernetesContextFor(&session.Session{TargetId: "tssh_1"}))
	assert.Nil(t, failing.kubernetesContextFor(&session.Session{TargetId: "ttcp_1"}))

	for name, tc := range map[string]struct {
		ws   *workerServiceServer
		sess *session.Session
	}{
		"no repository": {&workerServiceServer{}, kube},
		"factory error": {failing, kube},
		"nil session":   {&workerServiceServer{}, nil},
	} {
		hook := tc.ws.kubernetesContextFor(tc.sess)
		require.NotNil(t, hook, name)
		pc, err := hook(context.Background(), nil, nil, nil, req, nil, "sc_1", nil)
		require.Error(t, err, name)
		assert.Nil(t, pc, name)
		assert.NotContains(t, err.Error(), "canary-secret", name)
	}
}
