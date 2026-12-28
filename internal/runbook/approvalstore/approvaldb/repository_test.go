// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package approvaldb

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/runbook/approvalstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepository(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	iamRepo := iam.TestRepo(t, conn, db.TestWrapper(t))
	org, _ := iam.TestScopes(t, iamRepo)
	alice := iam.TestUser(t, iamRepo, org.GetPublicId()).GetPublicId()
	bob := iam.TestUser(t, iamRepo, org.GetPublicId()).GetPublicId()
	r, err := New(rw, rw)
	require.NoError(t, err)

	require.NoError(t, r.Request(ctx, "a1", alice, "fp", time.Hour))
	assert.ErrorIs(t, r.Request(ctx, "a1", alice, "fp", time.Hour), approvalstore.ErrExists)
	assert.ErrorIs(t, r.Request(ctx, "a2", alice, "fp", approvalstore.MaxTTL+time.Second), approvalstore.ErrInvalid)
	require.NoError(t, r.Request(ctx, "a7", alice, "fp", approvalstore.MaxTTL))

	assert.ErrorIs(t, r.Consume(ctx, "a1", alice, "fp"), approvalstore.ErrNotUsable)
	assert.ErrorIs(t, r.Decide(ctx, "a1", alice, true), approvalstore.ErrSelfApproval)
	assert.ErrorIs(t, r.Decide(ctx, "nope", bob, true), approvalstore.ErrNotFound)
	require.NoError(t, r.Decide(ctx, "a1", bob, true))
	assert.ErrorIs(t, r.Decide(ctx, "a1", bob, false), approvalstore.ErrNotPending)

	assert.ErrorIs(t, r.Consume(ctx, "a1", bob, "fp"), approvalstore.ErrNotFound)
	err = r.Consume(ctx, "a1", alice, "other-fp")
	assert.ErrorIs(t, err, approvalstore.ErrMismatch)
	assert.NotContains(t, err.Error(), "other-fp")

	// Only one of many concurrent uses succeeds.
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- r.Consume(ctx, "a1", alice, "fp")
		}()
	}
	wg.Wait()
	close(results)
	used := 0
	for err := range results {
		if err == nil {
			used++
		}
	}
	assert.Equal(t, 1, used)

	require.NoError(t, r.Request(ctx, "a3", alice, "fp", time.Hour))
	require.NoError(t, r.Decide(ctx, "a3", bob, false))
	assert.ErrorIs(t, r.Consume(ctx, "a3", alice, "fp"), approvalstore.ErrNotUsable)

	require.NoError(t, r.Request(ctx, "a4", alice, "fp", time.Millisecond))
	require.NoError(t, r.Request(ctx, "a5", alice, "fp", time.Second))
	require.NoError(t, r.Decide(ctx, "a5", bob, true))
	time.Sleep(1100 * time.Millisecond)
	assert.ErrorIs(t, r.Decide(ctx, "a4", bob, true), approvalstore.ErrExpired)
	assert.ErrorIs(t, r.Consume(ctx, "a5", alice, "fp"), approvalstore.ErrExpired)

	// The database refuses what the repository would never write.
	for name, q := range map[string]string{
		"reuse":         "update runbook_approval set state = 'approved' where public_id = 'a1'",
		"revive denied": "update runbook_approval set state = 'approved' where public_id = 'a3'",
		"longer life":   "update runbook_approval set expire_time = now() + interval '1 day' where public_id = 'a5'",
		"born approved": "insert into runbook_approval (public_id, requester_id, fingerprint, state, approver_id, expire_time) values ('a6', '" + alice + "', 'fp', 'approved', '" + bob + "', now() + interval '1 hour')",
		"self approval": "update runbook_approval set state = 'approved', approver_id = requester_id where public_id = 'a7'",
	} {
		_, err := rw.Exec(ctx, q, nil)
		assert.Error(t, err, name)
	}
}
