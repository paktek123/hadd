// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package reviewdb

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/target/tcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepository(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	iamRepo := iam.TestRepo(t, conn, db.TestWrapper(t))
	org, proj := iam.TestScopes(t, iamRepo)
	alice := iam.TestUser(t, iamRepo, org.GetPublicId()).GetPublicId()
	bob := iam.TestUser(t, iamRepo, org.GetPublicId()).GetPublicId()
	tar := tcp.TestTarget(ctx, t, conn, proj.GetPublicId(), "reviewed").GetPublicId()
	r, err := New(rw, rw)
	require.NoError(t, err)

	bind := func(rule, user, command string) Binding {
		b, err := Bind(rule, tar, user, []byte(command))
		require.NoError(t, err)
		return b
	}
	b := bind("rule", alice, "reboot now")

	id, approved, err := r.Open(ctx, b, "r1", time.Hour)
	require.NoError(t, err)
	assert.Equal(t, "r1", id)
	assert.False(t, approved)
	id, _, err = r.Open(ctx, b, "r2", time.Hour)
	require.NoError(t, err)
	assert.Equal(t, "r1", id, "the same command is not asked for twice")

	_, err = r.Consume(ctx, b)
	assert.ErrorIs(t, err, ErrNotApproved)
	assert.ErrorIs(t, r.Decide(ctx, "r1", alice, true), ErrSelfApproval)
	assert.ErrorIs(t, r.Decide(ctx, "nope", bob, true), ErrNotFound)
	require.NoError(t, r.Decide(ctx, "r1", bob, true))
	assert.ErrorIs(t, r.Decide(ctx, "r1", bob, false), ErrNotPending)
	_, approved, err = r.Open(ctx, b, "r3", time.Hour)
	require.NoError(t, err)
	assert.True(t, approved)

	// The approval covers nothing else.
	for name, other := range map[string]Binding{
		"command": bind("rule", alice, "reboot now "),
		"rule":    bind("other", alice, "reboot now"),
		"user":    bind("rule", bob, "reboot now"),
	} {
		_, err := r.Consume(ctx, other)
		assert.ErrorIs(t, err, ErrNotApproved, name)
	}

	// Only one of many concurrent uses succeeds.
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := r.Consume(ctx, b)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	used := 0
	for err := range results {
		if err == nil {
			used++
		} else {
			assert.ErrorIs(t, err, ErrNotApproved)
		}
	}
	assert.Equal(t, 1, used)

	// A used or denied review does not stop a new request.
	id, approved, err = r.Open(ctx, b, "r4", time.Hour)
	require.NoError(t, err)
	assert.Equal(t, "r4", id)
	assert.False(t, approved)
	require.NoError(t, r.Decide(ctx, "r4", bob, false))
	_, err = r.Consume(ctx, b)
	assert.ErrorIs(t, err, ErrNotApproved)

	// Expiry.
	short := bind("rule", alice, "short")
	_, _, err = r.Open(ctx, short, "s1", time.Second)
	require.NoError(t, err)
	require.NoError(t, r.Decide(ctx, "s1", bob, true))
	time.Sleep(1100 * time.Millisecond)
	_, err = r.Consume(ctx, short)
	assert.ErrorIs(t, err, ErrNotApproved)
	id, approved, err = r.Open(ctx, short, "s2", time.Hour)
	require.NoError(t, err)
	assert.Equal(t, "s2", id)
	assert.False(t, approved)
	assert.ErrorIs(t, r.Decide(ctx, "s1", bob, true), ErrExpired)

	// s2 is pending, so the user can have MaxPending-1 more.
	for i := range MaxPending - 1 {
		_, _, err := r.Open(ctx, bind("rule", alice, fmt.Sprint("flood", i)), fmt.Sprint("f", i), time.Hour)
		require.NoError(t, err)
	}
	_, _, err = r.Open(ctx, bind("rule", alice, "one too many"), "f_over", time.Hour)
	assert.ErrorIs(t, err, ErrTooMany)
	_, _, err = r.Open(ctx, short, "s3", time.Hour)
	assert.NoError(t, err, "an open review is still returned")

	_, _, err = r.Open(ctx, b, "r5", MaxTTL+time.Second)
	assert.ErrorIs(t, err, ErrInvalid)
	_, _, err = r.Open(ctx, Binding{RuleID: "rule", TargetID: tar, RequesterID: alice}, "r6", time.Hour)
	assert.ErrorIs(t, err, ErrInvalid, "a binding without a command")
	gone, err := Bind("rule", "ttcp_0000000000", bob, []byte("x"))
	require.NoError(t, err)
	_, _, err = r.Open(ctx, gone, "r7", time.Hour)
	assert.ErrorIs(t, err, ErrStore, "a target that does not exist")
}

func TestRepositoryBlocked(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	iamRepo := iam.TestRepo(t, conn, db.TestWrapper(t))
	org, proj := iam.TestScopes(t, iamRepo)
	requester := iam.TestUser(t, iamRepo, org.GetPublicId()).GetPublicId()
	approver := iam.TestUser(t, iamRepo, org.GetPublicId()).GetPublicId()
	tar := tcp.TestTarget(ctx, t, conn, proj.GetPublicId(), "reviewed").GetPublicId()
	r, err := New(rw, rw)
	require.NoError(t, err)
	open := func(rule, id string) Binding {
		b, err := Bind(rule, tar, requester, []byte("drop table x"))
		require.NoError(t, err)
		_, _, err = r.Open(ctx, b, id, time.Hour)
		require.NoError(t, err)
		return b
	}

	// A plain approval does not cover a blocked command, and stays usable.
	b := open("analyzer:plain", "p1")
	require.NoError(t, r.Decide(ctx, "p1", approver, true))
	_, err = r.ConsumeBlocked(ctx, b)
	assert.ErrorIs(t, err, ErrNotApproved)
	id, err := r.Consume(ctx, b)
	require.NoError(t, err)
	assert.Equal(t, "p1", id)

	b = open("analyzer:blocked", "b1")
	assert.ErrorIs(t, r.ApproveEvenIfBlocked(ctx, "b1", requester), ErrSelfApproval)
	require.NoError(t, r.ApproveEvenIfBlocked(ctx, "b1", approver))
	id, err = r.ConsumeBlocked(ctx, b)
	require.NoError(t, err)
	assert.Equal(t, "b1", id)
	_, err = r.ConsumeBlocked(ctx, b)
	assert.ErrorIs(t, err, ErrNotApproved, "used once")

	// A guardrail rule's review can not cover one.
	open("guardrail", "g1")
	assert.Error(t, r.ApproveEvenIfBlocked(ctx, "g1", approver))
	require.NoError(t, r.Decide(ctx, "g1", approver, true))
}
