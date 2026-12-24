// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBlockRegistrySharesPerSession(t *testing.T) {
	now := time.Unix(1000, 0)
	r := &blockRegistry{now: func() time.Time { return now }}
	fresh := func() *guardrails.BlockCounter {
		c, err := guardrails.NewBlockCounter(2)
		require.NoError(t, err)
		return c
	}
	until := now.Add(time.Hour)
	first := r.get("s_1", fresh(), until)
	first.Record()
	assert.Same(t, first, r.get("s_1", fresh(), until), "a reconnect keeps the count")
	assert.NotSame(t, first, r.get("s_2", fresh(), until))

	now = until.Add(time.Second)
	assert.NotSame(t, first, r.get("s_1", fresh(), now.Add(time.Hour)), "expired entries are dropped")
}
