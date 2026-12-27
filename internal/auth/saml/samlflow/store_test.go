// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package samlflow

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/auth/password"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStore(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	org, _ := iam.TestScopes(t, iam.TestRepo(t, conn, db.TestWrapper(t)))
	// Any auth method serves as the owner of the rows.
	am := password.TestAuthMethod(t, conn, org.PublicId)
	other := password.TestAuthMethod(t, conn, org.PublicId)
	s, err := NewStore(ctx, db.New(conn))
	require.NoError(t, err)
	now := time.Now()
	s.clock = func() time.Time { return now }
	secret := strings.Repeat("s", 32)

	assert.Error(t, s.StartRequest(ctx, am.PublicId, "_1", "short"))
	require.NoError(t, s.StartRequest(ctx, am.PublicId, "_1", secret))
	assert.Error(t, s.StartRequest(ctx, am.PublicId, "_1", secret))
	assert.ErrorIs(t, s.ConsumeRequest(ctx, am.PublicId, "_1", strings.Repeat("x", 32)), ErrRefused)
	assert.ErrorIs(t, s.ConsumeRequest(ctx, other.PublicId, "_1", secret), ErrRefused)
	require.NoError(t, s.ConsumeRequest(ctx, am.PublicId, "_1", secret))
	assert.ErrorIs(t, s.ConsumeRequest(ctx, am.PublicId, "_1", secret), ErrRefused)

	require.NoError(t, s.StartRequest(ctx, am.PublicId, "_2", secret))
	now = now.Add(MaxRequestLifetime)
	assert.ErrorIs(t, s.ConsumeRequest(ctx, am.PublicId, "_2", secret), ErrRefused, "expired")

	expiry := now.Add(time.Minute)
	require.NoError(t, s.UseAssertion(ctx, am.PublicId, "_a", expiry))
	assert.ErrorIs(t, s.UseAssertion(ctx, am.PublicId, "_a", expiry), ErrRefused)
	require.NoError(t, s.UseAssertion(ctx, other.PublicId, "_a", expiry))
	assert.ErrorIs(t, s.UseAssertion(ctx, am.PublicId, "_b", now.Add(-time.Hour)), ErrRefused)

	require.NoError(t, s.Purge(ctx))
	assert.ErrorIs(t, s.UseAssertion(ctx, am.PublicId, "_a", expiry), ErrRefused, "purge keeps live records")

	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.UseAssertion(ctx, am.PublicId, "_c", expiry) == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(1), ok.Load())
}
