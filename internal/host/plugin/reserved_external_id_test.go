// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package plugin

import (
	"context"
	"testing"

	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/host/plugin/store"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/plugin"
	"github.com/paktek123/hadd/internal/plugin/loopback"
	"github.com/paktek123/hadd/internal/scheduler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestRepository_ReservedExternalId(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	sched := scheduler.TestScheduler(t, conn, wrapper)
	testKms := kms.TestKms(t, conn, wrapper)
	_, prj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	plg := plugin.TestPlugin(t, conn, "test")

	var creates, updates int
	repo, err := NewRepository(ctx, rw, rw, testKms, sched, map[string]plgpb.HostPluginServiceClient{
		plg.GetPublicId(): &loopback.WrappingPluginHostClient{Server: &loopback.TestPluginHostServer{
			NormalizeCatalogDataFn: func(context.Context, *plgpb.NormalizeCatalogDataRequest) (*plgpb.NormalizeCatalogDataResponse, error) {
				return &plgpb.NormalizeCatalogDataResponse{}, nil
			},
			OnCreateCatalogFn: func(context.Context, *plgpb.OnCreateCatalogRequest) (*plgpb.OnCreateCatalogResponse, error) {
				creates++
				return &plgpb.OnCreateCatalogResponse{}, nil
			},
			OnUpdateCatalogFn: func(context.Context, *plgpb.OnUpdateCatalogRequest) (*plgpb.OnUpdateCatalogResponse, error) {
				updates++
				return &plgpb.OnUpdateCatalogResponse{}, nil
			},
		}},
	})
	require.NoError(t, err)

	catalog := func(externalId string) *HostCatalog {
		s, err := structpb.NewStruct(map[string]any{"role_external_id": externalId})
		require.NoError(t, err)
		attrs, err := proto.Marshal(s)
		require.NoError(t, err)
		return &HostCatalog{HostCatalog: &store.HostCatalog{
			ProjectId:  prj.GetPublicId(),
			PluginId:   plg.GetPublicId(),
			Attributes: attrs,
		}}
	}

	_, _, err = repo.CreateCatalog(ctx, catalog("hadd:p_1234567890"))
	require.ErrorContains(t, err, "must not start with")
	assert.Zero(t, creates)

	got, _, err := repo.CreateCatalog(ctx, catalog("team-a"))
	require.NoError(t, err)

	update := catalog("hadd:p_1234567890")
	update.PublicId = got.PublicId
	_, _, _, err = repo.UpdateCatalog(ctx, update, got.Version, []string{"attributes.role_external_id"})
	require.ErrorContains(t, err, "must not start with")
	assert.Zero(t, updates)
}
