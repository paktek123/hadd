// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequestflow_test

import (
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/accessrequests"
	"github.com/paktek123/hadd/api/roles"
	"github.com/paktek123/hadd/api/scopes"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A recursive list shows the requests of exactly the projects in which the
// caller holds the list grant, with the same visibility rule as a single list.
func TestAccessRequestRecursiveList(t *testing.T) {
	conf, err := config.DevController()
	require.NoError(t, err)
	conf.AccessRequests = &config.AccessRequestsConfig{Enabled: true, MaxTTL: time.Hour}
	c1 := controller.NewTestController(t, &controller.TestControllerOpts{
		Config:                 conf,
		InitialResourcesSuffix: "1234567890",
		Logger:                 hclog.New(&hclog.LoggerOptions{Name: t.Name(), Level: hclog.Error}),
	})
	ctx := c1.Context()
	admin := c1.Client().Clone()
	admin.SetToken(c1.Token().Token)
	user := c1.Client().Clone()
	user.SetToken(c1.UnprivilegedToken().Token)

	scopeClient := scopes.NewClient(admin)
	org, err := scopeClient.Create(ctx, "global", scopes.WithName("list-org"))
	require.NoError(t, err)
	roleClient := roles.NewClient(admin)
	newProject := func(name, adminActions string) string {
		t.Helper()
		p, err := scopeClient.Create(ctx, org.Item.Id, scopes.WithName(name), scopes.WithSkipDefaultRoleCreation(true))
		require.NoError(t, err)
		for principal, actions := range map[string]string{
			c1.UnprivilegedToken().UserId: "create,read,list",
			c1.Token().UserId:             adminActions,
		} {
			if actions == "" {
				continue
			}
			role, err := roleClient.Create(ctx, p.Item.Id, roles.WithName(name+"-"+principal))
			require.NoError(t, err)
			added, err := roleClient.AddPrincipals(ctx, role.Item.Id, role.Item.Version, []string{principal})
			require.NoError(t, err)
			_, err = roleClient.AddGrants(ctx, role.Item.Id, added.Item.Version,
				[]string{"ids=*;type=access-request;actions=" + actions})
			require.NoError(t, err)
		}
		_, err = accessrequests.NewClient(user).Create(ctx, p.Item.Id,
			accessrequests.WithJustification("incident 1"),
			accessrequests.WithGrants([]string{"ids=ttcp_1234567890;actions=authorize-session"}),
			accessrequests.WithDurationSeconds(600))
		require.NoError(t, err)
		return p.Item.Id
	}
	approves := newProject("approves", "approve,list")
	lists := newProject("lists", "list")
	none := newProject("none", "")

	listed := func(client *api.Client, scopeId string) []string {
		t.Helper()
		res, err := accessrequests.NewClient(client).List(ctx, scopeId, accessrequests.WithRecursive(true))
		require.NoError(t, err)
		var out []string
		for _, it := range res.Items {
			out = append(out, it.ScopeId)
		}
		return out
	}
	for _, root := range []string{"global", org.Item.Id} {
		// The requester sees their own requests everywhere they may list.
		assert.ElementsMatch(t, []string{approves, lists, none}, listed(user, root))
		// The admin approves in one project, only lists in another (where the
		// request is someone else's) and holds nothing in the third.
		assert.Equal(t, []string{approves}, listed(admin, root))
	}
}
