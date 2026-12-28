// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimsync

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/auth/ldap"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/scim/scimgrouppatch"
	"github.com/paktek123/hadd/internal/scim/scimstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChangeMembers(t *testing.T) {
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
	store, err := scimstore.NewRepository(ctx, rw, rw)
	require.NoError(t, err)
	source, err := store.CreateSource(ctx, org.PublicId, am.PublicId, "idp")
	require.NoError(t, err)

	linked := func(name string) string {
		account := ldap.TestAccount(t, conn, am, name)
		user := iam.TestUser(t, iamRepo, org.PublicId, iam.WithAccountIds(account.PublicId))
		require.NoError(t, store.LinkUser(ctx, source, scimstore.UserLink{UserId: user.PublicId, AccountId: account.PublicId, UserName: name}))
		return user.PublicId
	}
	alice, bob := linked("alice"), linked("bob")
	local := iam.TestUser(t, iamRepo, org.PublicId).PublicId
	other := iam.TestUser(t, iamRepo, org.PublicId).PublicId

	group := iam.TestGroup(t, conn, org.PublicId)
	unmanaged := iam.TestGroup(t, conn, org.PublicId)
	require.NoError(t, store.LinkGroup(ctx, source, group.PublicId, "g1"))
	iam.TestGroupMember(t, conn, group.PublicId, local)

	apply := func(kind scimgrouppatch.Kind, ids ...string) error {
		return ChangeMembers(ctx, store, iamRepo, source, group.PublicId, []scimgrouppatch.Change{{Kind: kind, MemberIds: ids}})
	}
	members := func() []string {
		_, got, err := iamRepo.LookupGroup(ctx, group.PublicId)
		require.NoError(t, err)
		var ids []string
		for _, m := range got {
			ids = append(ids, m.MemberId)
		}
		return ids
	}

	require.NoError(t, apply(scimgrouppatch.AddMembers, alice, local))
	assert.ElementsMatch(t, []string{alice, local}, members())
	assert.ErrorIs(t, apply(scimgrouppatch.AddMembers, bob, other), ErrNotManaged)
	assert.ElementsMatch(t, []string{alice, local}, members(), "nothing applied")
	assert.ErrorIs(t, apply(scimgrouppatch.RemoveMembers, local), ErrNotManaged)
	require.NoError(t, apply(scimgrouppatch.RemoveMembers, other), "absent member")
	require.NoError(t, apply(scimgrouppatch.ReplaceMembers, bob))
	assert.ElementsMatch(t, []string{bob, local}, members())
	require.NoError(t, apply(scimgrouppatch.ReplaceMembers))
	assert.ElementsMatch(t, []string{local}, members())
	assert.Error(t, apply(scimgrouppatch.Rename))

	err = ChangeMembers(ctx, store, iamRepo, source, unmanaged.PublicId, []scimgrouppatch.Change{{Kind: scimgrouppatch.AddMembers, MemberIds: []string{alice}}})
	assert.ErrorIs(t, err, ErrNotManaged)
}
