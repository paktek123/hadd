// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package paramstore

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/scheduler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeleteExpiredJob(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	iamRepo := iam.TestRepo(t, conn, wrapper)
	_, project := iam.TestScopes(t, iamRepo)
	requester := iam.TestUser(t, iamRepo, "global").PublicId
	repo, err := New(rw, rw, kmsCache)
	require.NoError(t, err)

	_, err = rw.Exec(ctx, `insert into runbook_approval (public_id, requester_id, fingerprint, expire_time)
		values ('rbap_short', ?, 'f', now() + interval '2 seconds')`, []any{requester})
	require.NoError(t, err)
	require.NoError(t, repo.Put(ctx, "rbap_short", project.PublicId, map[string]string{"A": "b"}))
	_, err = rw.Exec(ctx, `select pg_sleep(2.1)`, nil)
	require.NoError(t, err)

	s := scheduler.TestScheduler(t, conn, wrapper)
	assert.Error(t, RegisterJob(ctx, nil, repo))
	assert.Error(t, RegisterJob(ctx, s, nil))
	require.NoError(t, RegisterJob(ctx, s, repo))

	require.NoError(t, deleteExpiredJob{repo: repo}.Run(ctx, 0))
	n, err := repo.DeleteExpired(ctx)
	require.NoError(t, err)
	assert.Zero(t, n, "the job left a lapsed row")
}
