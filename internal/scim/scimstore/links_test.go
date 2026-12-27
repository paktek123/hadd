// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimstore

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/auth/ldap"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepository_Links(t *testing.T) {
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
	other, err := r.CreateSource(ctx, org.PublicId, am.PublicId, "other")
	require.NoError(t, err)

	users := map[string]string{}
	for _, name := range []string{"alice", "bob"} {
		account := ldap.TestAccount(t, conn, am, name)
		user := iam.TestUser(t, iamRepo, org.PublicId, iam.WithAccountIds(account.PublicId))
		require.NoError(t, r.LinkUser(ctx, source, UserLink{UserId: user.PublicId, AccountId: account.PublicId, UserName: name}))
		users[name] = user.PublicId
	}

	require.NoError(t, r.UpdateUserLink(ctx, source, users["alice"], "alice2", "e1"))
	got, err := r.LookupUser(ctx, source, users["alice"])
	require.NoError(t, err)
	assert.Equal(t, "alice2", got.UserName)
	assert.Equal(t, "e1", got.ExternalId)
	require.NoError(t, r.UpdateUserLink(ctx, source, users["alice"], "alice2", ""))
	got, err = r.LookupUser(ctx, source, users["alice"])
	require.NoError(t, err)
	assert.Empty(t, got.ExternalId)
	assert.ErrorIs(t, r.UpdateUserLink(ctx, source, users["bob"], "alice2", ""), ErrNotUnique)
	assert.ErrorIs(t, r.UpdateUserLink(ctx, other, users["alice"], "x", ""), ErrNotFound)
	assert.Error(t, r.UpdateUserLink(ctx, source, users["alice"], " ", ""))

	group := iam.TestGroup(t, conn, org.PublicId)
	require.NoError(t, r.LinkGroup(ctx, source, group.PublicId, "g1"))
	assert.ErrorIs(t, r.UnlinkGroup(ctx, other, group.PublicId), ErrNotFound)
	require.NoError(t, r.UnlinkGroup(ctx, source, group.PublicId))
	assert.ErrorIs(t, r.ManagesGroup(ctx, source, group.PublicId), ErrNotFound)
	_, _, err = iamRepo.LookupGroup(ctx, group.PublicId)
	require.NoError(t, err)
}
