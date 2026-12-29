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
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_1", false), "no holder")

	holder, err := rulesource.NewHolder(func(services.SessionRuleSet_Kind, []byte) ([]byte, string, error) {
		return []byte("compiled"), "hash", nil
	})
	require.NoError(t, err)
	ws.SetRuleSetSource(holder)
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_1", false), "empty holder")

	sel, err := rulesource.ParseRequiredFor([]string{"tssh_1"}, 1)
	require.NoError(t, err)
	require.NoError(t, holder.Reload(
		map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_MASKING: []byte("source")},
		rulesource.WithRequiredFor(services.SessionRuleSet_KIND_MASKING, sel),
	))
	assert.Error(t, ws.requireRuleSetSupport(ctx, "tssh_1", false))
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_1", true))
	assert.NoError(t, ws.requireRuleSetSupport(ctx, "tssh_2", false))
}
