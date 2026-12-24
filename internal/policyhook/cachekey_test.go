// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package policyhook

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Only the request time is left out of the key. The test walks every field of
// Input, so a field added later is covered without editing it.
func TestCacheKeyCoversEveryFieldButRequestTime(t *testing.T) {
	base, err := cacheKey(input())
	require.NoError(t, err)

	typ := reflect.TypeOf(Input{})
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		t.Run(name, func(t *testing.T) {
			in := input()
			switch v := reflect.ValueOf(&in).Elem().Field(i).Addr().Interface().(type) {
			case *string:
				*v += "x"
			case *[]string:
				*v = append(*v, "x")
			case *time.Time:
				*v = v.Add(time.Hour)
			default:
				t.Fatalf("unhandled field type %T", v)
			}
			got, err := cacheKey(in)
			require.NoError(t, err)
			if name == "RequestTime" {
				assert.Equal(t, base, got)
				return
			}
			assert.NotEqual(t, base, got)
		})
	}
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

// A cached denial is still audited, the authorizer receives the real request
// time and the caller's input is left unchanged.
func TestAuthorizeCachedDenyIsAudited(t *testing.T) {
	var body []byte
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"allow":false}`))
	})
	hk, em, calls := newHook(t, h, func(c *Config) { c.CacheTTL = 5 * time.Second })

	in := input()
	want := in.RequestTime
	for _, id := range []string{"req_1", "req_2"} {
		d, r := hk.Authorize(context.Background(), id, true, in)
		assert.Equal(t, Deny, d)
		assert.Equal(t, ReasonDeny, r)
	}
	assert.EqualValues(t, 1, atomic.LoadInt32(calls), "second call served from cache")
	assert.Equal(t, want, in.RequestTime)

	var sent Input
	require.NoError(t, json.Unmarshal(body, &sent))
	assert.True(t, want.Equal(sent.RequestTime), "authorizer got %s", sent.RequestTime)

	evs := em.events()
	require.Len(t, evs, 2)
	for i, id := range []string{"req_1", "req_2"} {
		assert.Equal(t, id, evs[i].RequestID)
		assert.Equal(t, Deny, evs[i].Decision)
		assert.Equal(t, ReasonDeny, evs[i].Reason)
	}
}
