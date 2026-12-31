// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package database

import (
	"net"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/dbaudit/queryevent"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandler_MongoDB(t *testing.T) {
	ctx, _ := testContext(t, true)
	pd, dials := testDialer(t)
	handler := New(Config{}).MongoDB()

	// A session with a guardrail or masking rule set is refused, as the relay
	// applies none.
	client, worker := net.Pipe()
	_, err := handler(ctx, ctx, decrypt, worker, pd, connId, sessionInput(t, "s_1234567890", "mongodb"), nil,
		proxy.WithSessionRuleSets(&services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{}}}))
	assert.Error(t, err)
	assert.True(t, closed(t, client))
	assert.Zero(t, *dials)

	_, client, err = call(t, ctx, handler, pd, "s_1234567890", "postgres")
	assert.Error(t, err)
	assert.True(t, closed(t, client))

	fn, _, err := call(t, ctx, handler, pd, "s_1234567890", "mongodb")
	require.NoError(t, err)
	assert.NotNil(t, fn)

	disabled, _ := testContext(t, false)
	_, _, err = call(t, disabled, handler, pd, "s_1234567890", "mongodb")
	assert.ErrorIs(t, err, queryevent.ErrAuditDisabled)

	_, err = proxy.LookupHandler("mongodb")
	assert.Error(t, err, "nothing reaches the handler before there is a target type")
}
