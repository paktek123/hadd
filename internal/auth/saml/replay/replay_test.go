// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package replay

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestCache(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	exp := now.Add(time.Minute)
	c := &Cache{limit: 2}
	assert.NoError(t, c.Use("idp", "_1", exp, now))
	assert.ErrorIs(t, c.Use("idp", "_1", exp, now), ErrReplayed)
	assert.NoError(t, c.Use("other", "_1", exp, now))
	assert.ErrorIs(t, c.Use("idp", "_2", exp, now), ErrReplayed, "full cache refuses")
	assert.NoError(t, c.Use("idp", "_2", exp.Add(time.Hour), exp), "expired entries are dropped")

	for _, bad := range [][2]string{{"", "_3"}, {"idp", ""}, {"idp", strings.Repeat("a", 300)}} {
		assert.ErrorIs(t, (&Cache{}).Use(bad[0], bad[1], exp, now), ErrReplayed)
	}
	assert.ErrorIs(t, (&Cache{}).Use("idp", "_3", now, now), ErrReplayed)
}

func TestCache_Concurrent(t *testing.T) {
	now := time.Now()
	var c Cache
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c.Use("idp", "_1", now.Add(time.Minute), now) == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(1), ok.Load())
}
