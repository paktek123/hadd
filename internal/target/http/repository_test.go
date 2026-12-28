// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package http_test

import (
	"context"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/credential"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/perms"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/http"
	"github.com/paktek123/hadd/internal/target/tcp"
	"github.com/paktek123/hadd/internal/types/action"
	"github.com/paktek123/hadd/internal/types/resource"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

	nt, err := target.New(ctx, http.Subtype, proj.PublicId, target.WithName("app"), target.WithDefaultPort(8443))
	require.NoError(t, err)
	created, err := repo.CreateTarget(ctx, nt)
	require.NoError(t, err)
	assert.Contains(t, created.GetPublicId(), http.TargetPrefix+"_")

	lookup := func() *http.Target {
		got, err := repo.LookupTarget(ctx, created.GetPublicId())
		require.NoError(t, err)
		ht, ok := got.(*http.Target)
		require.True(t, ok)
		return ht
	}
	assert.Equal(t, http.SchemeHttps, lookup().GetUpstreamScheme())

	update := func(change func(*http.Target), paths ...string) error {
		cur := lookup()
		up := &http.Target{Target: http.NewStoreForTest(cur.GetPublicId(), proj.PublicId)}
		change(up)
		_, _, err := repo.UpdateTarget(ctx, up, cur.GetVersion(), paths)
		return err
	}
	require.NoError(t, update(func(u *http.Target) { u.TlsServerName = "app.example.test" }, "TlsServerName"))
	assert.Equal(t, "app.example.test", lookup().GetTlsServerName())
	assert.Equal(t, http.SchemeHttps, lookup().GetUpstreamScheme())

	// Trust material and http exclude each other, also across two updates.
	assert.Error(t, update(func(u *http.Target) { u.UpstreamScheme = http.SchemeHttp }, "UpstreamScheme"))
	require.NoError(t, update(func(u *http.Target) { u.UpstreamScheme = http.SchemeHttp }, "UpstreamScheme", "TlsServerName"))
	assert.Equal(t, http.SchemeHttp, lookup().GetUpstreamScheme())
	assert.Empty(t, lookup().GetTlsServerName())
	assert.Error(t, update(func(u *http.Target) { u.TlsServerName = "app.example.test" }, "TlsServerName"))
	assert.Error(t, update(func(u *http.Target) { u.UpstreamScheme = "ftp" }, "UpstreamScheme"))
	assert.Error(t, update(func(*http.Target) {}, "UpstreamScheme"))
	assert.Error(t, update(func(u *http.Target) { u.TlsServerName = "10.0.0.1" }, "TlsServerName"))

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
			if ht, ok := l.(*http.Target); ok {
				found++
				assert.Equal(t, http.SchemeHttp, ht.GetUpstreamScheme())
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
	hooks := http.HooksForTest()
	lib := func(p credential.Purpose) []*target.CredentialLibrary {
		l, err := target.NewCredentialLibrary(ctx, "thttp_1", "clvlt_1", p, "vault-generic")
		require.NoError(t, err)
		return []*target.CredentialLibrary{l}
	}
	assert.NoError(t, hooks.VetCredentialSources(ctx, lib(credential.InjectedApplicationPurpose), nil))
	assert.Error(t, hooks.VetCredentialSources(ctx, lib(credential.BrokeredPurpose), nil))
}
