// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package plugin

import (
	"context"
	"errors"
	"testing"
	"time"

	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	hostplugin "github.com/paktek123/hadd/internal/plugin"
	"github.com/paktek123/hadd/internal/scheduler"
	"github.com/paktek123/hadd/internal/storage/plugin/store"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestManageStorageBucket(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	repo, err := NewRepository(ctx, rw, rw, kms.TestKms(t, conn, wrapper), scheduler.TestScheduler(t, conn, wrapper))
	require.NoError(t, err)
	org, proj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	plg := hostplugin.TestPlugin(t, conn, "manage-test", hostplugin.WithStorageFlag(true))
	clients := func(f *fakeStoragePlugin) map[string]plgpb.StoragePluginServiceClient {
		return map[string]plgpb.StoragePluginServiceClient{plg.GetPublicId(): f}
	}
	attrs := func(kv map[string]any) []byte {
		s, err := structpb.NewStruct(kv)
		require.NoError(t, err)
		b, err := proto.Marshal(s)
		require.NoError(t, err)
		return b
	}
	create := func(name string) *StorageBucket {
		sb, err := repo.CreateStorageBucket(ctx, &StorageBucket{
			StorageBucket: &store.StorageBucket{
				ScopeId: org.PublicId, PluginId: plg.GetPublicId(), Name: name, BucketName: "recordings",
				WorkerFilter: `"recorder" in "/tags/type"`, Attributes: attrs(map[string]any{"region": "a", "drop": "x"}),
			},
			Secrets: secretStruct(givenCanary),
		}, clients(&fakeStoragePlugin{persisted: secretStruct(persistedCanary)}))
		require.NoError(t, err)
		return sb
	}
	storedSecret := func(id string) string {
		s, err := repo.storedSecret(ctx, id)
		require.NoError(t, err)
		return s.Fields["k"].GetStringValue()
	}
	input := func(id string, mod func(*StorageBucket)) *StorageBucket {
		sb := &StorageBucket{StorageBucket: &store.StorageBucket{PublicId: id}}
		if mod != nil {
			mod(sb)
		}
		return sb
	}

	one, two := create("one"), create("two")

	t.Run("list", func(t *testing.T) {
		got, readAt, err := repo.listPage(ctx, []string{org.PublicId}, time.Time{}, nil, 10)
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.False(t, readAt.IsZero())
		for _, sb := range got {
			assert.Nil(t, sb.Secrets)
		}
		assert.Equal(t, two.PublicId, got[0].PublicId, "newest first")
		page, _, err := repo.listPage(ctx, []string{org.PublicId}, time.Time{}, got[0], 1)
		require.NoError(t, err)
		require.Len(t, page, 1)
		assert.Equal(t, one.PublicId, page[0].PublicId)
		page, _, err = repo.listPage(ctx, []string{org.PublicId}, readAt, nil, 10)
		require.NoError(t, err)
		assert.Empty(t, page, "nothing changed since the read")
		got, _, err = repo.listPage(ctx, []string{proj.PublicId}, time.Time{}, nil, 10)
		require.NoError(t, err)
		assert.Empty(t, got)
		_, _, err = repo.listPage(ctx, nil, time.Time{}, nil, 10)
		assert.Error(t, err)
		_, err = repo.estimatedCount(ctx)
		assert.NoError(t, err)
	})

	t.Run("update", func(t *testing.T) {
		f := &fakeStoragePlugin{}
		got, err := repo.UpdateStorageBucket(ctx, input(one.PublicId, func(sb *StorageBucket) { sb.Description = "d" }), 1,
			[]string{"Name", "Description"}, clients(f))
		require.NoError(t, err)
		assert.Empty(t, got.Name, "a masked empty name is cleared")
		assert.Equal(t, "d", got.Description)
		assert.EqualValues(t, 2, got.Version)
		assert.Zero(t, f.updated, "the plugin has nothing to check")

		// New attributes go to the plugin with the stored secret.
		got, err = repo.UpdateStorageBucket(ctx, input(one.PublicId, func(sb *StorageBucket) {
			sb.Attributes = attrs(map[string]any{"region": "b", "drop": nil})
		}), 2, []string{"Attributes"}, clients(f))
		require.NoError(t, err)
		assert.EqualValues(t, 3, got.Version)
		assert.Equal(t, map[string]any{"region": "b"}, f.lastSeen.NewBucket.Attributes.AsMap())
		assert.Equal(t, persistedCanary, f.lastSeen.Persisted.Data.Fields["k"].GetStringValue())
		assert.Equal(t, one.StorageBucketCredentialId, got.StorageBucketCredentialId)

		rotate := &fakeStoragePlugin{persisted: secretStruct("canary-second")}
		got, err = repo.UpdateStorageBucket(ctx, input(one.PublicId, func(sb *StorageBucket) { sb.Secrets = secretStruct("canary-third") }), 3,
			[]string{"Secrets"}, clients(rotate))
		require.NoError(t, err)
		assert.Nil(t, got.Secrets)
		assert.EqualValues(t, 4, got.Version)
		assert.NotEqual(t, one.StorageBucketCredentialId, got.StorageBucketCredentialId)
		assert.NotEqual(t, one.SecretsHmac, got.SecretsHmac)
		assert.Equal(t, "canary-second", storedSecret(one.PublicId))

		secrets := func(sb *StorageBucket) { sb.Secrets = secretStruct("canary-new") }
		name := func(sb *StorageBucket) { sb.Name = "two" }
		for n, tt := range map[string]struct {
			mod     func(*StorageBucket)
			version uint32
			mask    []string
			plugins map[string]plgpb.StoragePluginServiceClient
		}{
			"old version":      {secrets, 3, []string{"Secrets"}, clients(rotate)},
			"unknown field":    {nil, 4, []string{"BucketName"}, clients(rotate)},
			"no worker filter": {nil, 4, []string{"WorkerFilter"}, clients(rotate)},
			"empty secrets":    {nil, 4, []string{"Secrets"}, clients(rotate)},
			"no plugin":        {secrets, 4, []string{"Secrets"}, nil},
			"plugin error":     {secrets, 4, []string{"Secrets"}, clients(&fakeStoragePlugin{err: errors.New("echo canary-new")})},
			"nothing returned": {secrets, 4, []string{"Secrets"}, clients(&fakeStoragePlugin{})},
			"name taken":       {name, 4, []string{"Name"}, clients(rotate)},
		} {
			_, err := repo.UpdateStorageBucket(ctx, input(one.PublicId, tt.mod), tt.version, tt.mask, tt.plugins)
			require.Error(t, err, n)
			assert.NotContains(t, err.Error(), "canary", n)
		}
		found, err := repo.LookupStorageBucket(ctx, one.PublicId)
		require.NoError(t, err)
		assert.EqualValues(t, 4, found.Version)
		assert.Equal(t, "canary-second", storedSecret(one.PublicId))
	})

	t.Run("delete", func(t *testing.T) {
		assert.Error(t, repo.DeleteStorageBucket(ctx, two.PublicId, nil), "no plugin")
		failing := &fakeStoragePlugin{err: errors.New("canary-plugin")}
		err := repo.DeleteStorageBucket(ctx, two.PublicId, clients(failing))
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "canary")
		assert.Equal(t, persistedCanary, storedSecret(two.PublicId))

		tar := ssh.TestTarget(ctx, t, conn, proj.PublicId, "uses-bucket", target.WithAddress("127.0.0.1"))
		_, err = rw.Exec(ctx, "update target_ssh set storage_bucket_id = ? where public_id = ?", []any{two.PublicId, tar.GetPublicId()})
		require.NoError(t, err)
		unused := &fakeStoragePlugin{}
		require.Error(t, repo.DeleteStorageBucket(ctx, two.PublicId, clients(unused)))
		assert.Zero(t, unused.undone, "the plugin is not told of a refused delete")
		_, err = rw.Exec(ctx, "update target_ssh set storage_bucket_id = null where public_id = ?", []any{tar.GetPublicId()})
		require.NoError(t, err)

		f := &fakeStoragePlugin{}
		require.NoError(t, repo.DeleteStorageBucket(ctx, two.PublicId, clients(f)))
		assert.Equal(t, 1, f.undone)
		_, err = repo.LookupStorageBucket(ctx, two.PublicId)
		assert.Error(t, err)
		_, err = repo.LookupStorageBucketSecret(ctx, two.PublicId)
		assert.Error(t, err)
		assert.Error(t, repo.DeleteStorageBucket(ctx, two.PublicId, clients(f)))
	})
}
