// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimstore

import (
	"context"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/auth/ldap"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepository_DeleteUser_concurrentMemberChange(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	root := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, root)
	iamRepo := iam.TestRepo(t, conn, root)
	org, _ := iam.TestScopes(t, iamRepo)
	wrapper, err := kmsCache.GetWrapper(ctx, org.PublicId, kms.KeyPurposeDatabase)
	require.NoError(t, err)
	am := ldap.TestAuthMethod(t, conn, wrapper, org.PublicId, []string{"ldaps://ldap.example.com"})
	r, err := NewRepository(ctx, rw, rw)
	require.NoError(t, err)
	source, err := r.CreateSource(ctx, org.PublicId, am.PublicId, "idp")
	require.NoError(t, err)

	account := ldap.TestAccount(t, conn, am, "alice")
	user := iam.TestUser(t, iamRepo, org.PublicId, iam.WithAccountIds(account.PublicId)).PublicId
	require.NoError(t, r.LinkUser(ctx, source, UserLink{UserId: user, AccountId: account.PublicId, UserName: "alice"}))

	// The user is not a member yet: a change that adds it has read the version.
	managed := iam.TestGroup(t, conn, org.PublicId)
	require.NoError(t, r.LinkGroup(ctx, source, managed.PublicId, ""))
	local := iam.TestGroup(t, conn, org.PublicId)
	version := func(id string) uint32 {
		g, _, err := iamRepo.LookupGroup(ctx, id)
		require.NoError(t, err)
		return g.Version
	}
	read, localRead := version(managed.PublicId), version(local.PublicId)

	// A group linked while the delete runs waits for it.
	for _, q := range []string{
		`create function test_slow() returns trigger as $$ begin perform pg_sleep(2); return old; end; $$ language plpgsql`,
		`create trigger test_slow before delete on scim_user_link for each row execute function test_slow()`,
	} {
		_, err := rw.Exec(ctx, q, nil)
		require.NoError(t, err)
	}
	deleted := make(chan error, 1)
	go func() { deleted <- r.DeleteUser(ctx, source, user) }()
	time.Sleep(500 * time.Millisecond)
	late := iam.TestGroup(t, conn, org.PublicId)
	require.NoError(t, r.LinkGroup(ctx, source, late.PublicId, ""))
	_, err = r.LookupUser(ctx, source, user)
	assert.ErrorIs(t, err, ErrNotFound, "the link must be gone once the group is linked")
	require.NoError(t, <-deleted)

	_, _, err = iamRepo.SetGroupMembers(ctx, managed.PublicId, read, []string{user})
	assert.Error(t, err, "a change from before the delete")
	_, members, err := iamRepo.LookupGroup(ctx, managed.PublicId)
	require.NoError(t, err)
	assert.Empty(t, members)
	assert.Equal(t, localRead, version(local.PublicId))
}
