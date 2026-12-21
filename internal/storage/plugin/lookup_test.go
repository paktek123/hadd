// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package plugin

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/scheduler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLookupStorageBucketFailsClosed(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	repo, err := NewRepository(ctx, rw, rw, kms.TestKms(t, conn, wrapper), scheduler.TestScheduler(t, conn, wrapper))
	require.NoError(t, err)

	_, err = repo.LookupStorageBucket(ctx, "")
	require.Error(t, err)
	assert.True(t, errors.Match(errors.T(errors.InvalidParameter), err))

	_, err = repo.LookupStorageBucket(ctx, "sb_unknown123")
	require.Error(t, err)
	assert.True(t, errors.Match(errors.T(errors.RecordNotFound), err))

	s, err := repo.LookupStorageBucketSecret(ctx, "sb_unknown123")
	require.Error(t, err)
	assert.True(t, s.IsEmpty())
	assert.Contains(t, err.Error(), "sb_unknown123")
}
