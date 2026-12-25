// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A connection that was already open when another one used up the limit can
// open no more channels.
func TestGuardrails_LimitStopsOtherOpenConnections(t *testing.T) {
	resetSessionBlocks(t)
	cfg := &guardrailConfig{
		compiled: guardRules(t), emitter: &guardrails.RecordingEmitter{}, principalId: "u_1",
		blockLimit: 1, sharedUntil: time.Now().Add(time.Hour),
	}
	up, err := startGuardrails(context.Background(), cfg, "s_open", nil)
	require.NoError(t, err)
	a := &guardConn{u: up.(*guardUpstream)}

	other, err := startGuardrails(context.Background(), cfg, "s_open", nil)
	require.NoError(t, err)
	other.(*guardUpstream).counter.Record()

	_, _, err = a.OpenChannel("session", nil)
	assert.ErrorIs(t, err, errGuardrails)
}
