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
	"github.com/paktek123/hadd/internal/scim/scimfilter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepository_List(t *testing.T) {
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

	for _, name := range []string{"alice", "bob", "carol"} {
		account := ldap.TestAccount(t, conn, am, name)
		user := iam.TestUser(t, iamRepo, org.PublicId, iam.WithAccountIds(account.PublicId))
		require.NoError(t, r.LinkUser(ctx, source, UserLink{UserId: user.PublicId, AccountId: account.PublicId, UserName: name, ExternalId: "ext-" + name}))
	}
	group := iam.TestGroup(t, conn, org.PublicId, iam.WithName("Ops"))
	require.NoError(t, r.LinkGroup(ctx, source, group.PublicId, "g1"))

	got, total, err := r.ListUsers(ctx, source, nil, 2, 1)
	require.NoError(t, err)
	assert.Equal(t, 3, total)
	require.Len(t, got, 1)
	got, total, err = r.ListUsers(ctx, source, nil, 1, 0)
	require.NoError(t, err)
	assert.Equal(t, 3, total)
	assert.Empty(t, got)
	for _, f := range []scimfilter.Filter{{Attribute: "userName", Value: "ALICE"}, {Attribute: "externalId", Value: "ext-alice"}} {
		got, total, err = r.ListUsers(ctx, source, &f, 1, 10)
		require.NoError(t, err)
		assert.Equal(t, 1, total)
		require.Len(t, got, 1)
		assert.Equal(t, "alice", got[0].UserName)
	}
	got, total, err = r.ListUsers(ctx, other, &scimfilter.Filter{Attribute: "userName", Value: "alice"}, 1, 10)
	require.NoError(t, err)
	assert.Zero(t, total, "another source sees nothing")
	assert.Empty(t, got)
	_, _, err = r.ListUsers(ctx, source, &scimfilter.Filter{Attribute: "displayName", Value: "x"}, 1, 10)
	assert.ErrorIs(t, err, scimfilter.ErrUnsupported)

	groups, total, err := r.ListGroups(ctx, source, &scimfilter.Filter{Attribute: "displayName", Value: "ops"}, 1, 10)
	require.NoError(t, err)
	assert.Equal(t, 1, total)
	assert.Equal(t, []GroupLink{{GroupId: group.PublicId, DisplayName: "Ops", ExternalId: "g1"}}, groups)
	_, total, err = r.ListGroups(ctx, other, nil, 1, 10)
	require.NoError(t, err)
	assert.Zero(t, total)
	_, _, err = r.ListGroups(ctx, source, &scimfilter.Filter{Attribute: "userName", Value: "x"}, 1, 10)
	assert.ErrorIs(t, err, scimfilter.ErrUnsupported)
}
