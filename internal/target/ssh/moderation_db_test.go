// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh_test

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/target"
	targetssh "github.com/paktek123/hadd/internal/target/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An update with a version that is not the target's changes nothing, including
// whether a moderator is required.
func TestRepository_RequireModeratorStaleVersion(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	testKms := kms.TestKms(t, conn, wrapper)
	_, proj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	repo, err := target.NewRepository(ctx, rw, rw, testKms)
	require.NoError(t, err)
	tgt, err := target.New(ctx, targetssh.Subtype, proj.PublicId, target.WithName("moderated"), target.WithDefaultPort(22))
	require.NoError(t, err)
	created, err := repo.CreateTarget(ctx, tgt)
	require.NoError(t, err)

	update := func(t *testing.T, required bool, version uint32, mask ...string) int {
		t.Helper()
		upd := created.Clone()
		upd.(*targetssh.Target).SetRequireModerator(required)
		upd.SetDescription("changed")
		_, rows, err := repo.UpdateTarget(ctx, upd, version, mask)
		require.NoError(t, err)
		return rows
	}
	check := func(t *testing.T, required bool, version uint32) {
		t.Helper()
		got, err := repo.LookupTarget(ctx, created.GetPublicId())
		require.NoError(t, err)
		assert.Equal(t, required, got.(*targetssh.Target).GetRequireModerator())
		assert.Equal(t, version, got.GetVersion())
	}

	version := created.GetVersion()
	for _, mask := range [][]string{{"RequireModerator"}, {"RequireModerator", "Description"}} {
		assert.Zero(t, update(t, true, version+1, mask...), "%v", mask)
		check(t, false, version)
	}

	require.Equal(t, 1, update(t, true, version, "RequireModerator"))
	version++
	check(t, true, version)

	for _, mask := range [][]string{{"RequireModerator"}, {"RequireModerator", "Description"}} {
		assert.Zero(t, update(t, false, version-1, mask...), "%v", mask)
		check(t, true, version)
	}
}
