// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package oidc

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A sign-in that SCIM did not provision is refused before an account exists for
// it, so that a later SCIM create is not blocked by one.
func Test_upsertAccount_requireProvisionedUsers(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	root := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, root)
	rw := db.New(conn)
	r, err := NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	iamRepo := iam.TestRepo(t, conn, root)
	org, _ := iam.TestScopes(t, iamRepo)
	wrapper, err := kmsCache.GetWrapper(ctx, org.PublicId, kms.KeyPurposeDatabase)
	require.NoError(t, err)
	am := TestAuthMethod(t, conn, wrapper, org.PublicId, ActivePrivateState, "alice_rp", "fido",
		WithApiUrl(TestConvertToUrls(t, "https://hadd.example.com/callback")[0]), WithSigningAlgs(RS256))

	claims := func(sub string) map[string]any {
		return map[string]any{"iss": "https://idp.example.com", "sub": sub}
	}
	signIn := func(sub string) (*Account, error) {
		return r.upsertAccount(ctx, am, claims(sub), map[string]any{})
	}
	alice, err := signIn("alice")
	require.NoError(t, err)

	_, err = rw.Exec(ctx, `insert into scim_source (public_id, scope_id, auth_method_id, name) values ('scims_1234567890', ?, ?, 'idp')`,
		[]any{org.PublicId, am.PublicId})
	require.NoError(t, err)

	for _, sub := range []string{"alice", "bob"} {
		_, err = signIn(sub)
		assert.Truef(t, errors.Match(errors.T(errors.Forbidden), err), "%s: %v", sub, err)
	}
	accounts, _, err := r.queryAccounts(ctx, "auth_method_id = ?", []any{am.PublicId})
	require.NoError(t, err)
	assert.Len(t, accounts, 1, "no account for bob")

	user := iam.TestUser(t, iamRepo, org.PublicId, iam.WithAccountIds(alice.PublicId))
	_, err = rw.Exec(ctx, `insert into scim_user_link (user_id, source_id, account_id, user_name) values (?, 'scims_1234567890', ?, 'alice')`,
		[]any{user.PublicId, alice.PublicId})
	require.NoError(t, err)
	_, err = signIn("alice")
	assert.NoError(t, err)

	_, err = rw.Exec(ctx, `update scim_source set require_provisioned_users = false`, nil)
	require.NoError(t, err)
	_, err = signIn("bob")
	assert.NoError(t, err)
}
