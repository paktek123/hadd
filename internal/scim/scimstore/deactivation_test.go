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
	"github.com/paktek123/hadd/internal/session"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepository_Deactivate(t *testing.T) {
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
	atRepo, err := authtoken.NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	r, err := NewRepository(ctx, rw, rw)
	require.NoError(t, err)
	source, err := r.CreateSource(ctx, org.PublicId, am.PublicId, "idp")
	require.NoError(t, err)
	other, err := r.CreateSource(ctx, org.PublicId, am.PublicId, "other")
	require.NoError(t, err)

	account := ldap.TestAccount(t, conn, am, "alice")
	user := iam.TestUser(t, iamRepo, org.PublicId, iam.WithAccountIds(account.PublicId))
	require.NoError(t, r.LinkUser(ctx, source, UserLink{UserId: user.PublicId, AccountId: account.PublicId, UserName: "alice"}))

	login := func() (*authtoken.AuthToken, error) {
		u, err := iamRepo.LookupUserWithLogin(ctx, account.PublicId)
		require.NoError(t, err)
		return atRepo.CreateAuthToken(ctx, u, account.PublicId)
	}
	token, err := login()
	require.NoError(t, err)
	composed := session.TestSessionParams(t, conn, root, iamRepo)
	composed.UserId, composed.AuthTokenId = user.PublicId, token.PublicId
	sess := session.TestSession(t, conn, root, composed)
	canceling := func() int {
		n, err := r.count(ctx, `select count(*) from session_state where session_id = ? and state = 'canceling'`, []any{sess.PublicId})
		require.NoError(t, err)
		return n
	}
	require.Zero(t, canceling())

	assert.ErrorIs(t, r.Deactivate(ctx, other, user.PublicId), ErrNotFound, "another source")
	require.NoError(t, r.Deactivate(ctx, source, user.PublicId))
	require.NoError(t, r.Deactivate(ctx, source, user.PublicId), "again")
	got, err := r.Deactivated(ctx, user.PublicId)
	require.NoError(t, err)
	assert.True(t, got)
	assert.Equal(t, 1, canceling())

	found, err := atRepo.LookupAuthToken(ctx, token.PublicId)
	require.NoError(t, err)
	assert.Nil(t, found, "existing token is gone")
	_, err = login()
	assert.Error(t, err, "no new token")

	// Taking the account off the user would let it log in as a new one.
	_, err = rw.Exec(ctx, `update auth_account set iam_user_id = null where public_id = ?`, []any{account.PublicId})
	assert.Error(t, err)

	assert.ErrorIs(t, r.Reactivate(ctx, other, user.PublicId), ErrNotFound)
	require.NoError(t, r.Reactivate(ctx, source, user.PublicId))
	_, err = login()
	require.NoError(t, err)

	require.NoError(t, r.DeleteUser(ctx, source, user.PublicId))
	_, err = r.LookupUser(ctx, source, user.PublicId)
	assert.ErrorIs(t, err, ErrNotFound)
	_, err = login()
	assert.Error(t, err, "stays deactivated without the link")
	assert.ErrorIs(t, r.Reactivate(ctx, source, user.PublicId), ErrNotFound)
}
