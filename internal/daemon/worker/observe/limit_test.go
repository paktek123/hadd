// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLimiter_Pending(t *testing.T) {
	var l limiter
	var held []func(bool)
	for i := range maxPendingPerAddress {
		done, ok := l.admit(fmt.Sprintf("10.0.0.1:%d", i))
		require.True(t, ok)
		held = append(held, done)
	}
	_, ok := l.admit("10.0.0.1:999")
	assert.False(t, ok, "one address can not take every place")

	for i := 0; l.total < maxPending; i++ {
		_, ok := l.admit(fmt.Sprintf("10.0.1.%d:1", i))
		require.True(t, ok)
	}
	_, ok = l.admit("10.0.2.1:1")
	assert.False(t, ok, "all places are taken")

	held[0](false)
	held[0](false)
	_, ok = l.admit("10.0.2.1:1")
	assert.True(t, ok)
	_, ok = l.admit("10.0.2.2:1")
	assert.False(t, ok, "done counts once")
}

func TestLimiter_Failures(t *testing.T) {
	var l limiter
	try := func(addr string) bool {
		done, ok := l.admit(addr)
		if ok {
			done(true)
		}
		return ok
	}
	for range maxFailuresPerAddress {
		require.True(t, try("10.0.0.1:1"))
	}
	assert.False(t, try("10.0.0.1:2"))
	assert.True(t, try("10.0.0.2:1"), "another address is not locked out")

	// Many addresses together are bounded too.
	for i := 0; l.failed < maxFailures; i++ {
		require.True(t, try(fmt.Sprintf("10.0.1.%d:1", i)))
	}
	assert.False(t, try("10.0.3.1:1"))

	l.windowStart = time.Now().Add(-failureWindow)
	assert.True(t, try("10.0.0.1:1"), "a new window")
}
