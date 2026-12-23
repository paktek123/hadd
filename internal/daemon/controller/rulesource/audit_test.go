// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"context"
	"errors"
	"fmt"
	"testing"

	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/masking"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReloadAudited(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const canary = "canary-pattern"
	src, err := masking.EncodeRules([]masking.Rule{
		{ID: "m-1", ScopeID: "global", Detector: masking.KindRegex, Regex: canary, AppliesTo: masking.Selectors{AllTargets: true}, Enabled: true},
	})
	require.NoError(t, err)
	good := map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_MASKING: src}

	var events []ReloadEvent
	record := func(_ context.Context, e ReloadEvent) error { events = append(events, e); return nil }
	broken := func(context.Context, ReloadEvent) error { return errors.New("sink down") }

	h, err := NewHolder(WireCompiler)
	require.NoError(t, err)

	require.ErrorIs(t, h.ReloadAudited(ctx, "system", good, broken), ErrAudit)
	require.ErrorIs(t, h.ReloadAudited(ctx, "", good, record), ErrAudit)
	require.ErrorIs(t, h.ReloadAudited(ctx, "system", good, nil), ErrAudit)
	_, err = h.Get(services.SessionRuleSet_KIND_MASKING)
	require.ErrorIs(t, err, ErrNoSnapshot, "nothing is published without an audit event")

	require.NoError(t, h.ReloadAudited(ctx, "system", good, record))
	loaded, err := h.Get(services.SessionRuleSet_KIND_MASKING)
	require.NoError(t, err)

	bad := map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_MASKING: []byte(canary)}
	require.ErrorIs(t, h.ReloadAudited(ctx, "system", bad, record), ErrReloadRefused)
	kept, err := h.Get(services.SessionRuleSet_KIND_MASKING)
	require.NoError(t, err)
	assert.Equal(t, loaded.Hash, kept.Hash)

	require.Len(t, events, 2)
	assert.True(t, events[0].Loaded)
	assert.Equal(t, []string{"m-1"}, events[0].Sets[0].RuleIds)
	assert.Equal(t, loaded.Hash, events[0].Sets[0].Hash)
	assert.False(t, events[1].Loaded)
	assert.Empty(t, events[1].Sets)
	assert.NotContains(t, fmt.Sprintf("%+v", events), canary)
}

func TestReloadAuditedGuardrails(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mask, err := masking.EncodeRules([]masking.Rule{
		{ID: "m-1", ScopeID: "global", Detector: masking.KindRegex, Regex: "x", AppliesTo: masking.Selectors{AllTargets: true}, Enabled: true},
	})
	require.NoError(t, err)
	guard, err := guardrails.EncodeRules([]guardrails.Rule{{
		ID: "g-1", Name: "drop", ScopeID: "global",
		Match:     guardrails.Match{Kind: guardrails.MatchPrefix, Pattern: "DROP TABLE"},
		Action:    guardrails.ActionDeny,
		Selectors: guardrails.Selectors{AllTargets: true},
		Enabled:   true,
	}})
	require.NoError(t, err)

	h, err := NewHolder(WireCompiler)
	require.NoError(t, err)
	var ev ReloadEvent
	require.NoError(t, h.ReloadAudited(ctx, "system", map[services.SessionRuleSet_Kind][]byte{
		services.SessionRuleSet_KIND_GUARDRAILS: guard,
		services.SessionRuleSet_KIND_MASKING:    mask,
	}, func(_ context.Context, e ReloadEvent) error { ev = e; return nil }))
	require.Len(t, ev.Sets, 2)
	assert.Less(t, ev.Sets[0].Kind, ev.Sets[1].Kind)
	for _, s := range ev.Sets {
		want := "m-1"
		if s.Kind == services.SessionRuleSet_KIND_GUARDRAILS {
			want = "g-1"
		}
		assert.Equal(t, []string{want}, s.RuleIds)
	}

	err = h.ReloadAudited(ctx, "system", map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_MASKING: []byte("bad")},
		func(context.Context, ReloadEvent) error { return errors.New("sink down") })
	require.ErrorIs(t, err, ErrAudit)
}
