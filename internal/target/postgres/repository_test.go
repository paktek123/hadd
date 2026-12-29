// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/paktek123/hadd/globals"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/paktek123/hadd/internal/credential"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/perms"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/postgres"
	"github.com/paktek123/hadd/internal/target/tcp"
	"github.com/paktek123/hadd/internal/types/action"
	"github.com/paktek123/hadd/internal/types/resource"
)

func TestRepository(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	testKms := kms.TestKms(t, conn, wrapper)
	_, proj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	repo, err := target.NewRepository(ctx, rw, rw, testKms, target.WithPermissions([]perms.Permission{
		{GrantScopeId: proj.PublicId, Resource: resource.Target, Action: action.List, All: true},
	}))
	require.NoError(t, err)

	nt, err := target.New(ctx, postgres.Subtype, proj.PublicId, target.WithName("db"), target.WithDefaultPort(5432))
	require.NoError(t, err)
	created, err := repo.CreateTarget(ctx, nt)
	require.NoError(t, err)
	assert.Contains(t, created.GetPublicId(), postgres.TargetPrefix+"_")

	lookup := func() *postgres.Target {
		got, err := repo.LookupTarget(ctx, created.GetPublicId())
		require.NoError(t, err)
		ht, ok := got.(*postgres.Target)
		require.True(t, ok)
		return ht
	}
	update := func(change func(*postgres.Target), paths ...string) error {
		cur := lookup()
		up := &postgres.Target{Target: postgres.NewStoreForTest(cur.GetPublicId(), proj.PublicId)}
		change(up)
		_, _, err := repo.UpdateTarget(ctx, up, cur.GetVersion(), paths)
		return err
	}
	require.NoError(t, update(func(u *postgres.Target) { u.TlsServerName = "db.example.test" }, "TlsServerName"))
	assert.Equal(t, "db.example.test", lookup().GetTlsServerName())
	assert.Error(t, update(func(u *postgres.Target) { u.TlsServerName = "10.0.0.1" }, "TlsServerName"))
	assert.Error(t, update(func(u *postgres.Target) { u.CaCertificate = "not a certificate" }, "CaCertificate"))
	assert.Equal(t, "db.example.test", lookup().GetTlsServerName())

	// The scheme of a postgres target means nothing here.
	assert.Error(t, update(func(*postgres.Target) {}, "UpstreamScheme"))
	_, err = target.New(ctx, postgres.Subtype, proj.PublicId, target.WithName("s"), target.WithDefaultPort(5432), target.WithUpstreamScheme("https"))
	assert.Error(t, err)

	// Both list templates read the subtype back, next to another subtype.
	tcp.TestTarget(ctx, t, conn, proj.PublicId, "other", target.WithDefaultPort(22))
	all, ttime := target.TestListTargets(t, repo, ctx)
	require.Len(t, all, 2)
	first, _ := target.TestListTargets(t, repo, ctx, target.WithLimit(1))
	require.Len(t, first, 1)
	rest, _ := target.TestListTargets(t, repo, ctx, target.WithStartPageAfterItem(first[0]))
	require.Len(t, rest, 1)
	refreshed, _ := target.TestListTargetsRefresh(t, repo, ctx, ttime.Add(-time.Minute))
	require.Len(t, refreshed, 2)
	page, _ := target.TestListTargetsRefresh(t, repo, ctx, ttime.Add(-time.Minute), target.WithStartPageAfterItem(refreshed[0]))
	require.Len(t, page, 1)
	for _, list := range [][]target.Target{all, append(first, rest...), refreshed} {
		found := 0
		for _, l := range list {
			if ht, ok := l.(*postgres.Target); ok {
				found++
				assert.Equal(t, "db.example.test", ht.GetTlsServerName())
			}
		}
		assert.Equal(t, 1, found)
	}

	n, err := repo.DeleteTarget(ctx, created.GetPublicId())
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	deleted, _ := target.TestListDeletedIds(t, repo, ctx, ttime.Add(-time.Minute))
	assert.Contains(t, deleted, created.GetPublicId())
}

func TestCredentialPurpose(t *testing.T) {
	ctx := context.Background()
	hooks := postgres.HooksForTest()
	lib := func(p credential.Purpose) []*target.CredentialLibrary {
		l, err := target.NewCredentialLibrary(ctx, "tpg_1", "clvlt_1", p, string(globals.UsernamePasswordCredentialType))
		require.NoError(t, err)
		return []*target.CredentialLibrary{l}
	}
	assert.NoError(t, hooks.VetCredentialSources(ctx, lib(credential.InjectedApplicationPurpose), nil))
	assert.Error(t, hooks.VetCredentialSources(ctx, lib(credential.BrokeredPurpose), nil))

	// A library that does not issue a user name and password is refused.
	other, err := target.NewCredentialLibrary(ctx, "tpg_1", "clvlt_1", credential.InjectedApplicationPurpose, "unspecified")
	require.NoError(t, err)
	assert.Error(t, hooks.VetCredentialSources(ctx, []*target.CredentialLibrary{other}, nil))

	static := func(id string, p credential.Purpose) []*target.StaticCredential {
		c, err := target.NewStaticCredential(ctx, "tpg_1", id, p)
		require.NoError(t, err)
		return []*target.StaticCredential{c}
	}
	assert.NoError(t, hooks.VetCredentialSources(ctx, nil, static("credup_1", credential.InjectedApplicationPurpose)))
	assert.Error(t, hooks.VetCredentialSources(ctx, nil, static("credup_1", credential.BrokeredPurpose)))
	assert.Error(t, hooks.VetCredentialSources(ctx, nil, static("credjson_1", credential.InjectedApplicationPurpose)))
	assert.Error(t, hooks.VetCredentialSources(ctx, nil, static("credspk_1", credential.InjectedApplicationPurpose)))
}
