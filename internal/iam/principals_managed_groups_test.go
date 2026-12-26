// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package iam_test

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/auth/ldap"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Managed groups count as groups of the user.
func TestRepository_PrincipalsForUser_ManagedGroups(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	wrapper := db.TestWrapper(t)
	repo := iam.TestRepo(t, conn, wrapper)
	databaseWrapper, err := kms.TestKms(t, conn, wrapper).GetWrapper(ctx, globals.GlobalPrefix, kms.KeyPurposeDatabase)
	require.NoError(t, err)

	am := ldap.TestAuthMethod(t, conn, databaseWrapper, globals.GlobalPrefix, []string{"ldap://example.com"})
	mg := ldap.TestManagedGroup(t, conn, am, []string{"admins"})
	acct := ldap.TestAccount(t, conn, am, "alice", ldap.WithMemberOfGroups(ctx, "admins"))
	user := iam.TestUser(t, repo, globals.GlobalPrefix, iam.WithAccountIds(acct.PublicId))

	groups, _, err := repo.PrincipalsForUser(ctx, user.PublicId)
	require.NoError(t, err)
	assert.Equal(t, []string{mg.PublicId}, groups)
}
