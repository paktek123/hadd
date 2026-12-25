// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package iam_test

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepository_PrincipalsForUser(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	wrapper := db.TestWrapper(t)
	repo := iam.TestRepo(t, conn, wrapper)
	org, proj := iam.TestScopes(t, repo)

	user := iam.TestUser(t, repo, org.PublicId)
	other := iam.TestUser(t, repo, org.PublicId)
	group := iam.TestGroup(t, conn, org.PublicId)
	iam.TestGroupMember(t, conn, group.PublicId, user.PublicId)

	direct := iam.TestRole(t, conn, proj.PublicId)
	iam.TestUserRole(t, conn, direct.PublicId, user.PublicId)
	viaGroup := iam.TestRole(t, conn, org.PublicId)
	iam.TestGroupRole(t, conn, viaGroup.PublicId, group.PublicId)
	unrelated := iam.TestRole(t, conn, proj.PublicId)
	iam.TestUserRole(t, conn, unrelated.PublicId, other.PublicId)

	groups, roles, err := repo.PrincipalsForUser(ctx, user.PublicId)
	require.NoError(t, err)
	assert.Equal(t, []string{group.PublicId}, groups)
	assert.Contains(t, roles, direct.PublicId)
	assert.Contains(t, roles, viaGroup.PublicId)
	assert.NotContains(t, roles, unrelated.PublicId)

	_, _, err = repo.PrincipalsForUser(ctx, "")
	assert.Error(t, err)
}
