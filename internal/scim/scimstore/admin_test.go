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

func TestRepository_Admin(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	root := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, root)
	org, _ := iam.TestScopes(t, iam.TestRepo(t, conn, root))
	wrapper, err := kmsCache.GetWrapper(ctx, org.PublicId, kms.KeyPurposeDatabase)
	require.NoError(t, err)
	am := ldap.TestAuthMethod(t, conn, wrapper, org.PublicId, []string{"ldaps://ldap.example.com"})
	r, err := NewRepository(ctx, rw, rw)
	require.NoError(t, err)
	source, err := r.CreateSource(ctx, org.PublicId, am.PublicId, "idp")
	require.NoError(t, err)

	sources, err := r.ListSources(ctx, org.PublicId)
	require.NoError(t, err)
	require.Len(t, sources, 1)
	assert.Equal(t, source, sources[0].PublicId)
	assert.Equal(t, am.PublicId, sources[0].AuthMethodId)

	first, token, err := r.CreateToken(ctx, source, time.Hour)
	require.NoError(t, err)
	_, _, err = r.CreateToken(ctx, source, time.Hour)
	require.NoError(t, err)
	require.NoError(t, r.RevokeToken(ctx, source, first))
	tokens, err := r.ListTokens(ctx, source)
	require.NoError(t, err)
	require.Len(t, tokens, 2)
	revoked := 0
	for _, tk := range tokens {
		assert.False(t, tk.ExpirationTime.IsZero())
		if !tk.RevokedTime.IsZero() {
			revoked++
			assert.Equal(t, first, tk.PublicId)
		}
	}
	assert.Equal(t, 1, revoked)
	// Only the digest of the token that still works is listed.
	digests, err := r.ActiveTokenDigests(ctx)
	require.NoError(t, err)
	assert.Len(t, digests, 1)

	assert.ErrorIs(t, r.DeleteSource(ctx, "global", source), ErrNotFound)
	require.NoError(t, r.DeleteSource(ctx, org.PublicId, source))
	assert.ErrorIs(t, r.DeleteSource(ctx, org.PublicId, source), ErrNotFound)
	tokens, err = r.ListTokens(ctx, source)
	require.NoError(t, err)
	assert.Empty(t, tokens)
	_, err = r.Authenticate(ctx, source, "Bearer "+token)
	assert.ErrorIs(t, err, scimtoken.ErrUnauthorized)
}
