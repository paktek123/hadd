// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/controller/rulesource"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/masking"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const requirementCanary = "CANARY-rule-text-7f3a"

func canaryRuleSources(t *testing.T) map[services.SessionRuleSet_Kind][]byte {
	t.Helper()
	m, err := masking.EncodeRules([]masking.Rule{{
		ID: "m-1", ScopeID: "global", Detector: masking.KindRegex, Regex: requirementCanary,
		AppliesTo: masking.Selectors{AllTargets: true}, Enabled: true,
	}})
	require.NoError(t, err)
	g, err := guardrails.EncodeRules([]guardrails.Rule{{
		ID: "g-1", ScopeID: "global",
		Match:     guardrails.Match{Kind: guardrails.MatchPrefix, Pattern: requirementCanary},
		Action:    guardrails.ActionDeny,
		Selectors: guardrails.Selectors{AllTargets: true},
		Enabled:   true,
	}})
	require.NoError(t, err)
	return map[services.SessionRuleSet_Kind][]byte{
		services.SessionRuleSet_KIND_MASKING:    m,
		services.SessionRuleSet_KIND_GUARDRAILS: g,
	}
}

func TestSessionRuleSetsAllTargetsBothKinds(t *testing.T) {
	t.Parallel()
	sel, err := rulesource.ParseRequiredFor("all-targets", 1)
	require.NoError(t, err)
	h, err := rulesource.NewHolder(rulesource.WireCompiler)
	require.NoError(t, err)
	require.NoError(t, h.Reload(canaryRuleSources(t),
		rulesource.WithRequiredFor(services.SessionRuleSet_KIND_MASKING, sel),
		rulesource.WithRequiredFor(services.SessionRuleSet_KIND_GUARDRAILS, sel),
	))
	ws := &workerServiceServer{}
	ws.SetRuleSetSource(h)

	got, err := ws.sessionRuleSets(context.Background(), "tssh_1234567890")
	require.NoError(t, err)
	require.Len(t, got.GetRuleSets(), 2)

	// Recompute each hash from the delivered bytes, as the worker does.
	mask, guard := got.GetRuleSets()[0], got.GetRuleSets()[1]
	require.Equal(t, services.SessionRuleSet_KIND_MASKING, mask.GetKind())
	require.Equal(t, services.SessionRuleSet_KIND_GUARDRAILS, guard.GetKind())
	mrules, err := masking.DecodeRules(mask.GetCompiledSet(), masking.Limits{})
	require.NoError(t, err)
	assert.Equal(t, mask.GetSetHash(), masking.HashRules(mrules))
	grules, err := guardrails.DecodeRules(guard.GetCompiledSet(), guardrails.Limits{})
	require.NoError(t, err)
	assert.Equal(t, guard.GetSetHash(), guardrails.HashRules(grules))
}

// TestLookupSessionRequestNamesNoTarget pins that a worker's request has no
// field that could carry a target, so the requirement can only come from the
// stored session. A new request field must be reviewed against that.
func TestLookupSessionRequestNamesNoTarget(t *testing.T) {
	t.Parallel()
	fields := (&services.LookupSessionRequest{}).ProtoReflect().Descriptor().Fields()
	var names []string
	for i := range fields.Len() {
		names = append(names, string(fields.Get(i).Name()))
	}
	assert.ElementsMatch(t, []string{"session_id", "worker_id"}, names)
}

func TestSessionRuleSetsErrorsCarryNoRuleText(t *testing.T) {
	t.Parallel()
	const target = "tssh_1234567890"
	ctx := context.Background()
	sel, err := rulesource.ParseRequiredFor("all-targets", 1)
	require.NoError(t, err)
	sources := canaryRuleSources(t)
	h, err := rulesource.NewHolder(rulesource.WireCompiler)
	require.NoError(t, err)

	// A refused reload, with no snapshot published.
	err = h.Reload(map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_MASKING: []byte(requirementCanary)})
	require.ErrorIs(t, err, rulesource.ErrReloadRefused)
	assert.NotContains(t, err.Error(), requirementCanary)

	// A required kind that is not loaded.
	require.NoError(t, h.Reload(
		map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_MASKING: sources[services.SessionRuleSet_KIND_MASKING]},
		rulesource.WithRequiredFor(services.SessionRuleSet_KIND_GUARDRAILS, sel),
	))
	ws := &workerServiceServer{}
	ws.SetRuleSetSource(h)
	got, err := ws.sessionRuleSets(ctx, target)
	require.Error(t, err)
	assert.Nil(t, got)
	assert.NotContains(t, err.Error(), requirementCanary)

	// Source errors from the holder itself.
	_, err = h.SessionRuleSets([]services.SessionRuleSet_Kind{services.SessionRuleSet_Kind(99)})
	require.ErrorIs(t, err, rulesource.ErrInvalidRequirement)
	assert.NotContains(t, err.Error(), requirementCanary)
}
