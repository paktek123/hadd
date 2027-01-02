// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"testing"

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
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_1", false, false, false), "no holder")

	holder, err := rulesource.NewHolder(func(services.SessionRuleSet_Kind, []byte) ([]byte, string, error) {
		return []byte("compiled"), "hash", nil
	})
	require.NoError(t, err)
	ws.SetRuleSetSource(holder)
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_1", false, false, false), "empty holder")

	sel, err := rulesource.ParseRequiredFor([]string{"tssh_1"}, 1)
	require.NoError(t, err)
	require.NoError(t, holder.Reload(
		map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_MASKING: []byte("source")},
		rulesource.WithRequiredFor(services.SessionRuleSet_KIND_MASKING, sel),
	))
	assert.Error(t, ws.requireRuleSetSupport(ctx, "tssh_1", false, false, false))
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_1", true, false, false))
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_2", false, false, false))

	require.NoError(t, holder.Reload(
		map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_ANALYZER: []byte("source")},
		rulesource.WithRequiredFor(services.SessionRuleSet_KIND_ANALYZER, sel),
		rulesource.WithRequiredFor(services.SessionRuleSet_KIND_MASKING, rulesource.RequiredFor{}),
	))
	assert.Error(t, ws.requireRuleSetSupport(ctx, "tssh_1", true, false, false), "no analyzer model")
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_1", true, true, false))
	assert.Error(t, ws.requireRuleSetSupport(ctx, "tssh_1", false, true, false))

	// Database statements need a worker that says it inspects them.
	sel, err = rulesource.ParseRequiredFor([]string{"tpg_1", "tmy_1", "tssh_1"}, 1)
	require.NoError(t, err)
	require.NoError(t, holder.Reload(
		map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_GUARDRAILS: []byte("source")},
		rulesource.WithRequiredFor(services.SessionRuleSet_KIND_GUARDRAILS, sel),
		rulesource.WithRequiredFor(services.SessionRuleSet_KIND_ANALYZER, rulesource.RequiredFor{}),
	))
	for _, id := range []string{"tpg_1", "tmy_1"} {
		assert.Error(t, ws.requireRuleSetSupport(ctx, id, true, false, false), id)
		assert.NoError(t, ws.requireRuleSetSupport(ctx, id, true, false, true), id)
	}
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_1", true, false, false))

	// So does a redis target, whose worker reports it separately.
	sel, err = rulesource.ParseRequiredFor([]string{"trds_1"}, 1)
	require.NoError(t, err)
	require.NoError(t, holder.Reload(
		map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_GUARDRAILS: []byte("source")},
		rulesource.WithRequiredFor(services.SessionRuleSet_KIND_GUARDRAILS, sel),
	))
	assert.Error(t, ws.requireRuleSetSupport(ctx, "trds_1", true, false, false))
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "trds_1", true, false, true))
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

// A redis target needs a worker that says it inspects Redis commands.
func TestDatabaseGuardrailsSupported_Redis(t *testing.T) {
	older := &services.AuthorizeConnectionRequest{SessionDatabaseGuardrailsSupported: true, SessionMssqlGuardrailsSupported: true}
	newer := &services.AuthorizeConnectionRequest{SessionRedisGuardrailsSupported: true}
	assert.False(t, databaseGuardrailsSupported("trds_1234567890", older))
	assert.True(t, databaseGuardrailsSupported("trds_1234567890", newer))
	assert.True(t, isDatabaseTarget("trds_1234567890"))
}
