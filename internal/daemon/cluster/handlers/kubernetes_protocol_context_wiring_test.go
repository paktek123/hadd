// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"testing"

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
	good := &session.Session{PublicId: "s_1", TargetId: "tkube_1", Endpoint: "tcp://example.com:6443"}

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
		"wrong type":    {good, func(context.Context, string) (target.Target, error) { return nil, nil }, "s_1"},
	} {
		_, found, err := (&kubernetesSessionLookup{sess: tc.sess, lookup: tc.lookup}).LookupKubernetesTarget(ctx, tc.id)
		assert.ErrorIs(t, err, errKubernetesSessionTarget, name)
		assert.False(t, found, name)
	}

	ws := &workerServiceServer{}
	assert.Nil(t, ws.kubernetesContextFor(good), "no repository installed")
}
