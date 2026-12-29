// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package plugin

import (
	"context"
	"testing"

	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	hostplugin "github.com/paktek123/hadd/internal/plugin"
	"github.com/paktek123/hadd/internal/scheduler"
	"github.com/paktek123/hadd/internal/storage/endpointlist"
	"github.com/paktek123/hadd/internal/storage/plugin/store"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestCreateStorageBucket_EndpointNotAllowed(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	repo, err := NewRepository(ctx, rw, rw, kms.TestKms(t, conn, wrapper), scheduler.TestScheduler(t, conn, wrapper))
	require.NoError(t, err)
	org, _ := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	plg := hostplugin.TestPlugin(t, conn, "endpoint-test", hostplugin.WithStorageFlag(true))
	s, err := structpb.NewStruct(map[string]any{"endpoint_url": "http://169.254.169.254"})
	require.NoError(t, err)
	attrs, err := proto.Marshal(s)
	require.NoError(t, err)

	fake := &fakeStoragePlugin{persisted: secretStruct(persistedCanary)}
	_, err = repo.CreateStorageBucket(ctx, &StorageBucket{
		StorageBucket: &store.StorageBucket{
			ScopeId: org.PublicId, PluginId: plg.GetPublicId(), BucketName: "recordings",
			WorkerFilter: `"recorder" in "/tags/type"`, Attributes: attrs,
		},
		Secrets: secretStruct(givenCanary),
	}, map[string]plgpb.StoragePluginServiceClient{plg.GetPublicId(): endpointlist.Wrap(fake, endpointlist.List{})})
	require.ErrorContains(t, err, endpointlist.ErrNotAllowed.Error())
	require.NotContains(t, err.Error(), "169.254")
}
