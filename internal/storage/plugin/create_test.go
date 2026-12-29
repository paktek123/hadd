// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package plugin

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/storagebuckets"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	hostplugin "github.com/paktek123/hadd/internal/plugin"
	"github.com/paktek123/hadd/internal/scheduler"
	"github.com/paktek123/hadd/internal/storage/plugin/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	givenCanary     = "canary-given-secret"
	persistedCanary = "canary-persisted-secret"
)

type fakeStoragePlugin struct {
	plgpb.StoragePluginServiceClient
	persisted       *structpb.Struct
	err             error
	created, undone int

	updated  int
	lastSeen *plgpb.OnUpdateStorageBucketRequest
}

func (f *fakeStoragePlugin) OnUpdateStorageBucket(_ context.Context, req *plgpb.OnUpdateStorageBucketRequest, _ ...grpc.CallOption) (*plgpb.OnUpdateStorageBucketResponse, error) {
	f.updated++
	f.lastSeen = req
	if f.err != nil {
		return nil, f.err
	}
	if f.persisted == nil {
		return &plgpb.OnUpdateStorageBucketResponse{}, nil
	}
	return &plgpb.OnUpdateStorageBucketResponse{Persisted: &storagebuckets.StorageBucketPersisted{Data: f.persisted}}, nil
}

func (f *fakeStoragePlugin) OnCreateStorageBucket(context.Context, *plgpb.OnCreateStorageBucketRequest, ...grpc.CallOption) (*plgpb.OnCreateStorageBucketResponse, error) {
	f.created++
	if f.err != nil {
		return nil, f.err
	}
	return &plgpb.OnCreateStorageBucketResponse{Persisted: &storagebuckets.StorageBucketPersisted{Data: f.persisted}}, nil
}

func (f *fakeStoragePlugin) OnDeleteStorageBucket(context.Context, *plgpb.OnDeleteStorageBucketRequest, ...grpc.CallOption) (*plgpb.OnDeleteStorageBucketResponse, error) {
	f.undone++
	if f.err != nil {
		return nil, f.err
	}
	return &plgpb.OnDeleteStorageBucketResponse{}, nil
}

func secretStruct(v string) *structpb.Struct {
	return &structpb.Struct{Fields: map[string]*structpb.Value{"k": structpb.NewStringValue(v)}}
}

func TestCreateStorageBucket(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	repo, err := NewRepository(ctx, rw, rw, kms.TestKms(t, conn, wrapper), scheduler.TestScheduler(t, conn, wrapper))
	require.NoError(t, err)
	org, proj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	plg := hostplugin.TestPlugin(t, conn, "create-test", hostplugin.WithStorageFlag(true))

	attrs, err := proto.Marshal(&structpb.Struct{})
	require.NoError(t, err)
	bucket := func(mod ...func(*StorageBucket)) *StorageBucket {
		sb := &StorageBucket{
			StorageBucket: &store.StorageBucket{
				ScopeId: org.PublicId, PluginId: plg.GetPublicId(), Name: "b1", BucketName: "recordings",
				WorkerFilter: `"recorder" in "/tags/type"`, Attributes: attrs,
			},
			Secrets: secretStruct(givenCanary),
		}
		for _, m := range mod {
			m(sb)
		}
		return sb
	}
	clients := func(f *fakeStoragePlugin) map[string]plgpb.StoragePluginServiceClient {
		return map[string]plgpb.StoragePluginServiceClient{plg.GetPublicId(): f}
	}

	t.Run("stores the persisted secret", func(t *testing.T) {
		f := &fakeStoragePlugin{persisted: secretStruct(persistedCanary)}
		in := bucket()
		got, err := repo.CreateStorageBucket(ctx, in, clients(f))
		require.NoError(t, err)
		assert.Empty(t, in.PublicId, "the input is not changed")
		assert.Nil(t, got.Secrets)
		assert.NotEmpty(t, got.SecretsHmac)

		found, err := repo.LookupStorageBucket(ctx, got.PublicId)
		require.NoError(t, err)
		assert.EqualValues(t, 1, found.Version)
		secret, err := repo.LookupStorageBucketSecret(ctx, got.PublicId)
		require.NoError(t, err)
		stored := &structpb.Struct{}
		require.NoError(t, proto.Unmarshal(secret.Bytes(), stored))
		assert.Equal(t, persistedCanary, stored.Fields["k"].GetStringValue())

		var encrypted [][]byte
		rows, err := rw.Query(ctx, `select secrets_encrypted from storage_bucket_credential_managed_secret where storage_bucket_id = ?`, []any{got.PublicId})
		require.NoError(t, err)
		defer rows.Close()
		for rows.Next() {
			var b []byte
			require.NoError(t, rows.Scan(&b))
			encrypted = append(encrypted, b)
		}
		require.Len(t, encrypted, 1)
		assert.False(t, bytes.Contains(encrypted[0], []byte(persistedCanary)))

		dup := &fakeStoragePlugin{persisted: secretStruct(persistedCanary)}
		_, err = repo.CreateStorageBucket(ctx, bucket(), clients(dup))
		require.Error(t, err)
		assert.Equal(t, 1, dup.undone, "the plugin is told to undo a failed create")
	})

	t.Run("refusals", func(t *testing.T) {
		name := func(sb *StorageBucket) { sb.Name = "refused" }
		ok := func() *fakeStoragePlugin { return &fakeStoragePlugin{persisted: secretStruct(persistedCanary)} }
		tests := []struct {
			name   string
			in     *StorageBucket
			plugin *fakeStoragePlugin
		}{
			{"no secrets", bucket(name, func(sb *StorageBucket) { sb.Secrets = nil }), ok()},
			{"no worker filter", bucket(name, func(sb *StorageBucket) { sb.WorkerFilter = "" }), ok()},
			{"bad worker filter", bucket(name, func(sb *StorageBucket) { sb.WorkerFilter = "((" }), ok()},
			{"no bucket name", bucket(name, func(sb *StorageBucket) { sb.BucketName = " " }), ok()},
			{"project scope", bucket(name, func(sb *StorageBucket) { sb.ScopeId = proj.PublicId }), ok()},
			{"plugin error", bucket(name), &fakeStoragePlugin{err: errors.New("echo " + givenCanary)}},
			{"nothing to persist", bucket(name), &fakeStoragePlugin{}},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				got, err := repo.CreateStorageBucket(ctx, tt.in, clients(tt.plugin))
				require.Error(t, err)
				assert.Nil(t, got)
				assert.NotContains(t, err.Error(), "canary")
			})
		}
		_, err := repo.CreateStorageBucket(ctx, bucket(name), nil)
		assert.Error(t, err, "no plugin client")

		var buckets []*StorageBucket
		require.NoError(t, rw.SearchWhere(ctx, &buckets, "name = ?", []any{"refused"}))
		assert.Empty(t, buckets)
	})
}
