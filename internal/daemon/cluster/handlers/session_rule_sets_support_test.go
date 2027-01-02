// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/guardrails"

	"github.com/paktek123/hadd/internal/daemon/controller/rulesource"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A worker that does not say it enforces rule sets gets no connection to a
// target that requires one.
func TestRequireRuleSetSupport(t *testing.T) {
	ctx := context.Background()
	ws := &workerServiceServer{}
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_1", false, false, false, false), "no holder")

	holder, err := rulesource.NewHolder(func(services.SessionRuleSet_Kind, []byte) ([]byte, string, error) {
		return []byte("compiled"), "hash", nil
	})
	require.NoError(t, err)
	ws.SetRuleSetSource(holder)
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_1", false, false, false, false), "empty holder")

	sel, err := rulesource.ParseRequiredFor([]string{"tssh_1"}, 1)
	require.NoError(t, err)
	require.NoError(t, holder.Reload(
		map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_MASKING: []byte("source")},
		rulesource.WithRequiredFor(services.SessionRuleSet_KIND_MASKING, sel),
	))
	assert.Error(t, ws.requireRuleSetSupport(ctx, "tssh_1", false, false, false, false))
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_1", true, false, false, false))
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_2", false, false, false, false))

	require.NoError(t, holder.Reload(
		map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_ANALYZER: []byte("source")},
		rulesource.WithRequiredFor(services.SessionRuleSet_KIND_ANALYZER, sel),
		rulesource.WithRequiredFor(services.SessionRuleSet_KIND_MASKING, rulesource.RequiredFor{}),
	))
	assert.Error(t, ws.requireRuleSetSupport(ctx, "tssh_1", true, false, false, false), "no analyzer model")
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_1", true, true, false, false))
	assert.Error(t, ws.requireRuleSetSupport(ctx, "tssh_1", false, true, false, false))

	// Database statements need a worker that says it inspects them.
	sel, err = rulesource.ParseRequiredFor([]string{"tpg_1", "tmy_1", "tssh_1"}, 1)
	require.NoError(t, err)
	require.NoError(t, holder.Reload(
		map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_GUARDRAILS: []byte("source")},
		rulesource.WithRequiredFor(services.SessionRuleSet_KIND_GUARDRAILS, sel),
		rulesource.WithRequiredFor(services.SessionRuleSet_KIND_ANALYZER, rulesource.RequiredFor{}),
	))
	for _, id := range []string{"tpg_1", "tmy_1"} {
		assert.Error(t, ws.requireRuleSetSupport(ctx, id, true, false, false, false), id)
		assert.NoError(t, ws.requireRuleSetSupport(ctx, id, true, false, true, true), id)
	}
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_1", true, false, false, false))
}

// A mssql target needs a worker that says it inspects SQL Server statements.
func TestDatabaseGuardrailsSupported(t *testing.T) {
	older := &services.AuthorizeConnectionRequest{SessionDatabaseGuardrailsSupported: true}
	newer := &services.AuthorizeConnectionRequest{SessionMssqlGuardrailsSupported: true}
	assert.True(t, databaseGuardrailsSupported("tpg_1234567890", older))
	assert.False(t, databaseGuardrailsSupported("tms_1234567890", older))
	assert.True(t, databaseGuardrailsSupported("tms_1234567890", newer))
	assert.False(t, databaseGuardrailsSupported("tmy_1234567890", newer))
}

// A configured require_review rule needs a worker that can hold statements.
func TestRequireRuleSetSupport_ConfiguredReviewRule(t *testing.T) {
	ctx := context.Background()
	holder, err := rulesource.NewHolder(func(_ services.SessionRuleSet_Kind, source []byte) ([]byte, string, error) {
		rule := guardrails.Rule{ID: "r1", Action: guardrails.Action(source), Selectors: guardrails.Selectors{AllTargets: true}}
		if string(source) == "other target" {
			rule.Action = guardrails.ActionRequireReview
			rule.Selectors = guardrails.Selectors{TargetIDs: []string{"tpg_2"}}
		}
		b, err := guardrails.EncodeRules([]guardrails.Rule{rule})
		return b, "hash", err
	})
	require.NoError(t, err)
	ws := &workerServiceServer{}
	ws.SetRuleSetSource(holder)
	sel, err := rulesource.ParseRequiredFor([]string{"tpg_1"}, 1)
	require.NoError(t, err)
	load := func(source string) {
		require.NoError(t, holder.Reload(
			map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_GUARDRAILS: []byte(source)},
			rulesource.WithRequiredFor(services.SessionRuleSet_KIND_GUARDRAILS, sel),
		))
	}

	load(string(guardrails.ActionRequireReview))
	assert.ErrorContains(t, ws.requireRuleSetSupport(ctx, "tpg_1", true, false, true, false), msgNoReviews)
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tpg_1", true, false, true, true))

	load(string(guardrails.ActionDeny))
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tpg_1", true, false, true, false), "deny only")

	load("other target")
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tpg_1", true, false, true, false), "rule names another target")
}
