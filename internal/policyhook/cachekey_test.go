// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package policyhook

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCacheKeyIgnoresRequestTime(t *testing.T) {
	in := Input{UserID: "u_1", TargetID: "ttcp_1", RequestTime: time.Unix(1, 0)}
	a, err := cacheKey(in)
	require.NoError(t, err)
	in.RequestTime = time.Unix(2, 3)
	b, err := cacheKey(in)
	require.NoError(t, err)
	assert.Equal(t, a, b)

	in.UserID = "u_2"
	c, err := cacheKey(in)
	require.NoError(t, err)
	assert.NotEqual(t, a, c)
}

// Calls that differ only in request time share a cached denial, never an ALLOW.
func TestAuthorizeCacheAcrossRequestTimes(t *testing.T) {
	now := time.Unix(1700000000, 0)
	ttl := func(c *Config) { c.CacheTTL = 5 * time.Second; c.Now = func() time.Time { return now } }
	call := func(h *Hook) {
		in := input()
		in.RequestTime = now
		h.Authorize(context.Background(), "req", true, in)
		now = now.Add(time.Second)
	}

	hk, _, calls := newHook(t, reply(200, `{"allow":false}`), ttl)
	call(hk)
	call(hk)
	assert.EqualValues(t, 1, atomic.LoadInt32(calls), "deny served from cache")
	now = now.Add(5 * time.Second)
	call(hk)
	assert.EqualValues(t, 2, atomic.LoadInt32(calls), "expired entry reaches the backend")

	hk, _, calls = newHook(t, reply(200, `{"allow":true}`), ttl)
	call(hk)
	call(hk)
	assert.EqualValues(t, 2, atomic.LoadInt32(calls), "allow is never cached")
}
