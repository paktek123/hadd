// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"context"
	"testing"

	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/masking"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReload_SelectorsCarryForward(t *testing.T) {
	t.Parallel()
	const target = "tssh_1234567890"
	sel, err := ParseRequiredFor([]string{target}, 1)
	require.NoError(t, err)
	sources := map[services.SessionRuleSet_Kind][]byte{kindMask: []byte("mask-rules")}
	h, err := NewHolder(fakeCompiler)
	require.NoError(t, err)
	require.NoError(t, h.Reload(sources, WithRequiredFor(kindMask, sel)))

	require.NoError(t, h.Reload(sources))
	assert.Equal(t, []services.SessionRuleSet_Kind{kindMask}, h.View().RequiredKinds(target))

	require.NoError(t, h.Reload(sources, WithRequiredFor(kindMask, RequiredFor{})))
	assert.Empty(t, h.View().RequiredKinds(target))
}

func TestReloadAudited_RecordsSelectorScopeWithoutIds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	sel, err := ParseRequiredFor([]string{"tssh_1234567890", "tssh_0987654321"}, 1)
	require.NoError(t, err)
	h, err := NewHolder(WireCompiler)
	require.NoError(t, err)
	src, err := masking.EncodeRules([]masking.Rule{{ID: "m-1", ScopeID: "global", Detector: masking.KindRegex, Regex: "x", AppliesTo: masking.Selectors{AllTargets: true}, Enabled: true}})
	require.NoError(t, err)
	var got ReloadEvent
	emit := func(_ context.Context, ev ReloadEvent) error { got = ev; return nil }
	require.NoError(t, h.ReloadAudited(ctx, "system", map[services.SessionRuleSet_Kind][]byte{kindMask: src}, emit, WithRequiredFor(kindMask, sel)))
	assert.Equal(t, []RequiredSummary{{Kind: kindMask, TargetCount: 2}}, got.Required)
}
