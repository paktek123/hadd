// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package plugin

import (
	"context"
	"testing"

	"github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	hostplugin "github.com/paktek123/hadd/internal/plugin"
	"github.com/paktek123/hadd/internal/plugin/loopback"
	"github.com/paktek123/hadd/internal/scheduler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A host that exists but is not a member of any set being synced must not keep
// the addresses it no longer has.
func TestSetSyncJob_ReturningHostLosesOldAddresses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	sched := scheduler.TestScheduler(t, conn, wrapper)
	plg := hostplugin.TestPlugin(t, conn, "returning")
	plgm := map[string]plugin.HostPluginServiceClient{
		plg.GetPublicId(): loopback.NewWrappingPluginHostClient(&loopback.TestPluginServer{}),
	}
	job, err := newSetSyncJob(ctx, rw, rw, kmsCache, plgm)
	require.NoError(t, err)
	repo, err := NewRepository(ctx, rw, rw, kmsCache, sched, plgm)
	require.NoError(t, err)
	_, prj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))

	for _, tc := range []struct {
		name string
		// whether the host stays a member of a set that this sync leaves out
		inOtherSet bool
	}{
		{name: "left every set"},
		{name: "member of a set that is not synced", inOtherSet: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cat := TestCatalog(t, conn, prj.GetPublicId(), plg.GetPublicId())
			synced := TestSet(t, conn, kmsCache, sched, cat, plgm)
			other := TestSet(t, conn, kmsCache, sched, cat, plgm)
			sync := func(setIds []string, ip, dns string, present bool) {
				var hosts []*plugin.ListHostsResponseHost
				if present {
					hosts = []*plugin.ListHostsResponseHost{{
						ExternalId:  "web",
						IpAddresses: []string{ip},
						DnsNames:    []string{dns},
						SetIds:      setIds,
					}}
				}
				_, err := job.upsertAndCleanHosts(ctx, cat, setIds, hosts)
				require.NoError(t, err)
			}

			if tc.inOtherSet {
				sync([]string{synced.GetPublicId(), other.GetPublicId()}, "10.0.0.1", "old.example.com", true)
			} else {
				sync([]string{synced.GetPublicId()}, "10.0.0.1", "old.example.com", true)
			}
			sync([]string{synced.GetPublicId()}, "", "", false)
			sync([]string{synced.GetPublicId()}, "10.0.0.2", "new.example.com", true)

			hosts, _, _, err := repo.listHosts(ctx, cat.GetPublicId())
			require.NoError(t, err)
			require.Len(t, hosts, 1)
			assert.Equal(t, []string{"10.0.0.2"}, hosts[0].IpAddresses)
			assert.Equal(t, []string{"new.example.com"}, hosts[0].DnsNames)
			wantSets := []string{synced.GetPublicId()}
			if tc.inOtherSet {
				wantSets = append(wantSets, other.GetPublicId())
			}
			assert.ElementsMatch(t, wantSets, hosts[0].SetIds)
		})
	}
}
