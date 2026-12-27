// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/accessrequest"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type countingExpirer struct{ n atomic.Int32 }

func (c *countingExpirer) Run(context.Context, time.Time) (accessrequest.SweepResult, error) {
	c.n.Add(1)
	return accessrequest.SweepResult{}, errors.New("boom")
}

func TestRunAccessRequestSweeper(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	c := &countingExpirer{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runAccessRequestSweeper(ctx, c, time.Millisecond)
	}()
	// A failing run does not stop the loop.
	require.Eventually(t, func() bool { return c.n.Load() >= 3 }, 5*time.Second, time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sweeper did not stop")
	}
}

func TestBuildAccessRequestServer_SweeperExpiresStoredRequests(t *testing.T) {
	// The expiry writes an audit record and fails closed without an eventer.
	c := event.TestEventerConfig(t, t.Name())
	lock := &sync.Mutex{}
	require.NoError(t, event.InitSysEventer(testLogger(t, lock), lock, t.Name(), event.WithEventerConfig(&c.EventerConfig)))
	t.Cleanup(func() { event.TestResetSystEventer(t) })

	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	wrapper := db.TestWrapper(t)
	testKms := kms.TestKms(t, conn, wrapper)
	rw := db.New(conn)
	_, proj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	user := iam.TestUser(t, iam.TestRepo(t, conn, wrapper), "global")

	srv, sweeper := buildAccessRequestServer(ctx, rw, testKms, &config.AccessRequestsConfig{Enabled: true, MaxTTL: time.Hour}, nil)
	require.NotNil(t, srv)
	require.NotNil(t, sweeper)

	repo, err := accessrequest.NewDBRepository(ctx, rw, rw, testKms)
	require.NoError(t, err)
	svc := sweeper.Repo
	id, err := db.NewPublicId(ctx, "ar")
	require.NoError(t, err)
	req, err := accessrequest.New(accessrequest.SystemClock{}, id, user.PublicId, proj.PublicId, []string{"ids=ttcp_1234567890;actions=authorize-session"}, "why", time.Hour)
	require.NoError(t, err)
	_, err = svc.Create(ctx, req)
	require.NoError(t, err)

	res, err := sweeper.Run(ctx, time.Now())
	require.NoError(t, err)
	assert.Zero(t, res.Expired)
	res, err = sweeper.Run(ctx, time.Now().Add(25*time.Hour))
	require.NoError(t, err)
	assert.Equal(t, 1, res.Expired)
	got, err := repo.Get(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, accessrequest.StateExpired, got.State)
}

func TestBuildAccessRequestServer_SweeperHonoursPendingTTL(t *testing.T) {
	// The expiry writes an audit record and fails closed without an eventer.
	c := event.TestEventerConfig(t, t.Name())
	lock := &sync.Mutex{}
	require.NoError(t, event.InitSysEventer(testLogger(t, lock), lock, t.Name(), event.WithEventerConfig(&c.EventerConfig)))
	t.Cleanup(func() { event.TestResetSystEventer(t) })

	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	wrapper := db.TestWrapper(t)
	testKms := kms.TestKms(t, conn, wrapper)
	rw := db.New(conn)
	_, proj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	user := iam.TestUser(t, iam.TestRepo(t, conn, wrapper), "global")

	srv, sweeper := buildAccessRequestServer(ctx, rw, testKms, &config.AccessRequestsConfig{Enabled: true, MaxTTL: time.Hour, PendingTTL: 10 * time.Minute}, nil)
	require.NotNil(t, srv)
	require.NotNil(t, sweeper)

	repo, err := accessrequest.NewDBRepository(ctx, rw, rw, testKms)
	require.NoError(t, err)
	svc := sweeper.Repo
	id, err := db.NewPublicId(ctx, "ar")
	require.NoError(t, err)
	req, err := accessrequest.New(accessrequest.SystemClock{}, id, user.PublicId, proj.PublicId, []string{"ids=ttcp_1234567890;actions=authorize-session"}, "why", time.Hour)
	require.NoError(t, err)
	_, err = svc.Create(ctx, req)
	require.NoError(t, err)

	res, err := sweeper.Run(ctx, time.Now())
	require.NoError(t, err)
	assert.Zero(t, res.Expired)
	res, err = sweeper.Run(ctx, time.Now().Add(11*time.Minute))
	require.NoError(t, err)
	assert.Equal(t, 1, res.Expired)
	got, err := repo.Get(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, accessrequest.StateExpired, got.State)
}
