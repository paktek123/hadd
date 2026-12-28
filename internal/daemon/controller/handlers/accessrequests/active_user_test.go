// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequests

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestActiveUserLookup(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	repo := iam.TestRepo(t, conn, db.TestWrapper(t))
	org, _ := iam.TestScopes(t, repo)
	user := iam.TestUser(t, repo, org.GetPublicId()).GetPublicId()
	lookup := ActiveUserLookup(rw)

	active, err := lookup(ctx, user)
	require.NoError(t, err)
	assert.True(t, active)

	active, err = lookup(ctx, "u_doesnotexist")
	require.NoError(t, err)
	assert.False(t, active)

	_, err = rw.Exec(ctx, "insert into iam_user_deactivation (user_id) values (?)", []any{user})
	require.NoError(t, err)
	active, err = lookup(ctx, user)
	require.NoError(t, err)
	assert.False(t, active)

	for _, f := range []func(context.Context, string) (bool, error){ActiveUserLookup(nil), lookup} {
		active, err = f(ctx, "")
		assert.Error(t, err)
		assert.False(t, active)
	}
}
