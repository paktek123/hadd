// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/controller/rulesource"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeRuleSetsSource struct {
	calls int
	out   *services.SessionRuleSets
	err   error
}

func (f *fakeRuleSetsSource) SessionRuleSets([]services.SessionRuleSet_Kind) (*services.SessionRuleSets, error) {
	f.calls++
	return f.out, f.err
}

func TestSessionRuleSetsForWorker(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	masking := []services.SessionRuleSet_Kind{services.SessionRuleSet_KIND_MASKING}
	good := &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{
		{Kind: services.SessionRuleSet_KIND_MASKING, CompiledSet: []byte("c"), SetHash: "h"},
	}}
	const canary = "CANARY-compiled-rules"

	t.Run("nothing required leaves the response unchanged", func(t *testing.T) {
		t.Parallel()
		src := &fakeRuleSetsSource{out: good}
		got, err := sessionRuleSetsForWorker(ctx, src, nil)
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Zero(t, src.calls, "source must not be consulted")
		got, err = sessionRuleSetsForWorker(ctx, nil, nil)
		require.NoError(t, err)
		assert.Nil(t, got)
	})
	t.Run("required without a source fails closed", func(t *testing.T) {
		t.Parallel()
		got, err := sessionRuleSetsForWorker(ctx, nil, masking)
		require.Error(t, err)
		assert.Nil(t, got)
	})
	t.Run("source error fails closed with fixed text", func(t *testing.T) {
		t.Parallel()
		src := &fakeRuleSetsSource{err: errors.New(canary)}
		got, err := sessionRuleSetsForWorker(ctx, src, masking)
		require.Error(t, err)
		assert.Nil(t, got)
		assert.NotContains(t, err.Error(), canary)
	})
	t.Run("nil or short payload fails closed", func(t *testing.T) {
		t.Parallel()
		for _, out := range []*services.SessionRuleSets{nil, {}} {
			got, err := sessionRuleSetsForWorker(ctx, &fakeRuleSetsSource{out: out}, masking)
			require.Error(t, err)
			assert.Nil(t, got)
		}
	})
	t.Run("required and built returns the payload", func(t *testing.T) {
		t.Parallel()
		got, err := sessionRuleSetsForWorker(ctx, &fakeRuleSetsSource{out: good}, masking)
		require.NoError(t, err)
		require.Len(t, got.GetRuleSets(), 1)
		assert.Equal(t, "h", got.GetRuleSets()[0].GetSetHash())
	})
}

// TestDefaultRuleSetWiringIsInert pins the enforcement-first state: with no
// holder, or a holder without selectors, LookupSession adds nothing.
func TestDefaultRuleSetWiringIsInert(t *testing.T) {
	t.Parallel()
	ws := &workerServiceServer{}
	ws.SetRuleSetSource(nil)
	assert.True(t, ws.ruleSetSource == nil, "a nil holder must not become a typed nil source")
	got, err := ws.sessionRuleSets(context.Background(), "tssh_1234567890")
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestSessionRuleSetsFromSelectors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const target, other = "tssh_1234567890", "tssh_0987654321"
	sel, err := rulesource.ParseRequiredFor([]string{target}, 1)
	require.NoError(t, err)
	newWs := func(t *testing.T, opts ...rulesource.ReloadOption) *workerServiceServer {
		h, err := rulesource.NewHolder(func(services.SessionRuleSet_Kind, []byte) ([]byte, string, error) {
			return []byte("c"), "h", nil
		})
		require.NoError(t, err)
		require.NoError(t, h.Reload(map[services.SessionRuleSet_Kind][]byte{
			services.SessionRuleSet_KIND_MASKING: []byte("m"),
		}, opts...))
		ws := &workerServiceServer{}
		ws.SetRuleSetSource(h)
		return ws
	}

	t.Run("no selector requires nothing", func(t *testing.T) {
		got, err := newWs(t).sessionRuleSets(ctx, target)
		require.NoError(t, err)
		assert.Nil(t, got)
	})
	t.Run("only the selected target gets the selected kind", func(t *testing.T) {
		ws := newWs(t, rulesource.WithRequiredFor(services.SessionRuleSet_KIND_MASKING, sel))
		got, err := ws.sessionRuleSets(ctx, target)
		require.NoError(t, err)
		require.Len(t, got.GetRuleSets(), 1)
		assert.Equal(t, services.SessionRuleSet_KIND_MASKING, got.GetRuleSets()[0].GetKind())
		got, err = ws.sessionRuleSets(ctx, other)
		require.NoError(t, err)
		assert.Nil(t, got)
	})
	t.Run("required kind that is not loaded fails closed", func(t *testing.T) {
		ws := newWs(t, rulesource.WithRequiredFor(services.SessionRuleSet_KIND_GUARDRAILS, sel))
		got, err := ws.sessionRuleSets(ctx, target)
		require.Error(t, err)
		assert.Nil(t, got)
	})
}

func TestSetRuleSetSource(t *testing.T) {
	t.Parallel()
	h, err := rulesource.NewHolder(func(services.SessionRuleSet_Kind, []byte) ([]byte, string, error) {
		return []byte("c"), "h", nil
	})
	require.NoError(t, err)
	ws := &workerServiceServer{}
	ws.SetRuleSetSource(h)
	assert.Same(t, h, ws.ruleSetSource)
}
