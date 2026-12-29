// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimstore

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/auth/ldap"
	"github.com/paktek123/hadd/internal/authtoken"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A user the source did not provision gets no auth token from its auth method
// (#1237).
func TestRepository_RequireProvisionedUsers(t *testing.T) {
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
	unprovisioned := ldap.TestAuthMethod(t, conn, wrapper, org.PublicId, []string{"ldaps://other.example.com"})
	atRepo, err := authtoken.NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	r, err := NewRepository(ctx, rw, rw)
	require.NoError(t, err)

	login := func(accountId string) error {
		u, err := iamRepo.LookupUserWithLogin(ctx, accountId)
		require.NoError(t, err)
		_, err = atRepo.CreateAuthToken(ctx, u, accountId)
		return err
	}
	newUser := func(am *ldap.AuthMethod, name string) (string, string) {
		account := ldap.TestAccount(t, conn, am, name)
		user := iam.TestUser(t, iamRepo, org.PublicId, iam.WithAccountIds(account.PublicId))
		return user.PublicId, account.PublicId
	}
	_, mallory := newUser(am, "mallory")
	_, elsewhere := newUser(unprovisioned, "mallory")
	require.NoError(t, login(mallory), "no source yet")

	source, err := r.CreateSource(ctx, org.PublicId, am.PublicId, "idp")
	require.NoError(t, err)
	aliceUser, alice := newUser(am, "alice")
	require.NoError(t, r.LinkUser(ctx, source, UserLink{UserId: aliceUser, AccountId: alice, UserName: "alice"}))

	assert.NoError(t, login(alice))
	assert.ErrorContains(t, login(mallory), "check constraint violated")
	assert.NoError(t, login(elsewhere), "an auth method without a source")

	require.NoError(t, r.SetRequireProvisionedUsers(ctx, source, false))
	assert.NoError(t, login(mallory))
	require.NoError(t, r.SetRequireProvisionedUsers(ctx, source, true))
	assert.Error(t, login(mallory))
}
