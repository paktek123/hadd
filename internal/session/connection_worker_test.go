// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepository_ConnectionsOnlyOnWorker(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	iamRepo := iam.TestRepo(t, conn, wrapper)
	kmsCache := kms.TestKms(t, conn, wrapper)
	repo, err := NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	connRepo, err := NewConnectionRepository(ctx, rw, rw, kmsCache, WithWorkerStateDelay(0))
	require.NoError(t, err)
	one, two := server.TestKmsWorker(t, conn, wrapper), server.TestKmsWorker(t, conn, wrapper)

	sess := TestDefaultSession(t, conn, wrapper, iamRepo, WithDbOpts(db.WithSkipVetForWrite(true)))
	_, _, err = repo.ActivateSession(ctx, sess.GetPublicId(), sess.Version, []byte("foo"))
	require.NoError(t, err)

	only := func(workerId string) bool {
		got, err := repo.ConnectionsOnlyOnWorker(ctx, sess.GetPublicId(), workerId)
		require.NoError(t, err)
		return got
	}
	assert.False(t, only(one.GetPublicId()), "no connections")

	_, err = connRepo.AuthorizeConnection(ctx, sess.GetPublicId(), one.GetPublicId())
	require.NoError(t, err)
	assert.True(t, only(one.GetPublicId()))
	assert.False(t, only(two.GetPublicId()))

	_, err = connRepo.AuthorizeConnection(ctx, sess.GetPublicId(), two.GetPublicId())
	require.NoError(t, err)
	assert.False(t, only(one.GetPublicId()), "spread over two workers")
	assert.False(t, only(two.GetPublicId()), "spread over two workers")

	_, err = repo.ConnectionsOnlyOnWorker(ctx, "", one.GetPublicId())
	require.Error(t, err)
	_, err = repo.ConnectionsOnlyOnWorker(ctx, sess.GetPublicId(), "")
	require.Error(t, err)
}
