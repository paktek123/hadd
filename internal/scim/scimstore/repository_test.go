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
	"github.com/paktek123/hadd/internal/scim/scimtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepository(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	root := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, root)
	iamRepo := iam.TestRepo(t, conn, root)
	org, _ := iam.TestScopes(t, iamRepo)
	dbWrapper, err := kmsCache.GetWrapper(ctx, org.PublicId, kms.KeyPurposeDatabase)
	require.NoError(t, err)
	am := ldap.TestAuthMethod(t, conn, dbWrapper, org.PublicId, []string{"ldaps://ldap.example.com"})

	r, err := NewRepository(ctx, rw, rw)
	require.NoError(t, err)
	now := time.Now()
	r.clock = func() time.Time { return now }

	source, err := r.CreateSource(ctx, org.PublicId, am.PublicId, "idp")
	require.NoError(t, err)
	_, err = r.CreateSource(ctx, org.PublicId, am.PublicId, "idp")
	assert.ErrorIs(t, err, ErrNotUnique)
	other, err := r.CreateSource(ctx, org.PublicId, am.PublicId, "other")
	require.NoError(t, err)

	for _, bad := range []time.Duration{0, -time.Second, MaxTokenLifetime + 1} {
		_, _, err := r.CreateToken(ctx, source, bad)
		assert.Error(t, err)
	}
	tokenId, token, err := r.CreateToken(ctx, source, time.Hour)
	require.NoError(t, err)
	got, err := r.Authenticate(ctx, source, "Bearer "+token)
	require.NoError(t, err)
	assert.Equal(t, tokenId, got)
	for _, c := range [][2]string{{other, "Bearer " + token}, {"scims_nobody", "Bearer " + token}, {source, token}, {source, "Basic " + token}, {source, ""}} {
		_, err := r.Authenticate(ctx, c[0], c[1])
		assert.ErrorIs(t, err, scimtoken.ErrUnauthorized)
	}
	assert.ErrorIs(t, r.RevokeToken(ctx, other, tokenId), ErrNotFound)
	require.NoError(t, r.RevokeToken(ctx, source, tokenId))
	_, err = r.Authenticate(ctx, source, "Bearer "+token)
	assert.ErrorIs(t, err, scimtoken.ErrUnauthorized)
	assert.ErrorIs(t, r.RevokeToken(ctx, source, tokenId), ErrNotFound)

	_, token, err = r.CreateToken(ctx, source, time.Hour)
	require.NoError(t, err)
	now = now.Add(time.Hour)
	_, err = r.Authenticate(ctx, source, "Bearer "+token)
	assert.ErrorIs(t, err, scimtoken.ErrUnauthorized, "expired")

	account := ldap.TestAccount(t, conn, am, "alice")
	user := iam.TestUser(t, iamRepo, org.PublicId, iam.WithAccountIds(account.PublicId))
	stranger := iam.TestUser(t, iamRepo, org.PublicId)
	link := UserLink{UserId: user.PublicId, AccountId: account.PublicId, UserName: "alice", ExternalId: "e1"}
	assert.Error(t, r.LinkUser(ctx, source, UserLink{UserId: stranger.PublicId, AccountId: account.PublicId, UserName: "bob"}))
	require.NoError(t, r.LinkUser(ctx, source, link))
	assert.ErrorIs(t, r.LinkUser(ctx, other, link), ErrNotUnique, "a user has one source")
	found, err := r.LookupUser(ctx, source, user.PublicId)
	require.NoError(t, err)
	assert.Equal(t, link, found)
	_, err = r.LookupUser(ctx, other, user.PublicId)
	assert.ErrorIs(t, err, ErrNotFound)
	_, err = r.LookupUser(ctx, source, stranger.PublicId)
	assert.ErrorIs(t, err, ErrNotFound)

	group := iam.TestGroup(t, conn, org.PublicId)
	assert.ErrorIs(t, r.ManagesGroup(ctx, source, group.PublicId), ErrNotFound)
	require.NoError(t, r.LinkGroup(ctx, source, group.PublicId, ""))
	require.NoError(t, r.ManagesGroup(ctx, source, group.PublicId))
	assert.ErrorIs(t, r.ManagesGroup(ctx, other, group.PublicId), ErrNotFound)
}
