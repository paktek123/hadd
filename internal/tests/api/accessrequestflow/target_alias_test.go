// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequestflow_test

import (
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/api/accessrequests"
	"github.com/paktek123/hadd/api/aliases"
	"github.com/paktek123/hadd/api/roles"
	"github.com/paktek123/hadd/api/scopes"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/paktek123/hadd/internal/cmd/commands/accessrequestscmd"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// "access-requests create -target <alias>" stores the id the alias pointed to
// when the request was filed. Repointing the alias afterwards changes nothing
// about the stored grant, what the approver sees or the audit record.
func TestAccessRequestTargetAliasRepointedAfterFiling(t *testing.T) {
	events := event.TestEventerConfig(t, t.Name())
	conf, err := config.DevController()
	require.NoError(t, err)
	conf.AccessRequests = &config.AccessRequestsConfig{Enabled: true, MaxTTL: time.Hour}
	c1 := controller.NewTestController(t, &controller.TestControllerOpts{
		Config:                 conf,
		InitialResourcesSuffix: "1234567890",
		Logger:                 hclog.New(&hclog.LoggerOptions{Name: t.Name(), Level: hclog.Error}),
		EventerConfig:          &events.EventerConfig,
	})
	ctx := c1.Context()
	admin := c1.Client().Clone()
	admin.SetToken(c1.Token().Token)
	user := c1.Client().Clone()
	user.SetToken(c1.UnprivilegedToken().Token)

	scopeClient := scopes.NewClient(admin)
	org, err := scopeClient.Create(ctx, "global", scopes.WithName("alias-org"))
	require.NoError(t, err)
	project, err := scopeClient.Create(ctx, org.Item.Id, scopes.WithName("alias-project"), scopes.WithSkipDefaultRoleCreation(true))
	require.NoError(t, err)
	projectId := project.Item.Id

	roleClient := roles.NewClient(admin)
	addRole := func(name, principal string, grants ...string) {
		t.Helper()
		role, err := roleClient.Create(ctx, projectId, roles.WithName(name))
		require.NoError(t, err)
		added, err := roleClient.AddPrincipals(ctx, role.Item.Id, role.Item.Version, []string{principal})
		require.NoError(t, err)
		_, err = roleClient.AddGrants(ctx, role.Item.Id, added.Item.Version, grants)
		require.NoError(t, err)
	}
	// Resolving an alias needs permission to read the target.
	addRole("requesters", c1.UnprivilegedToken().UserId,
		"ids=*;type=access-request;actions=create,read,list",
		"ids=*;type=target;actions=read")
	addRole("approvers", c1.Token().UserId,
		"ids=*;type=access-request;actions=approve,read,list",
		"ids=*;type=*;actions=*")

	newTarget := func(name string) string {
		t.Helper()
		res, err := targets.NewClient(admin).Create(ctx, "tcp", projectId,
			targets.WithName(name), targets.WithAddress("127.0.0.1"), targets.WithTcpTargetDefaultPort(22))
		require.NoError(t, err)
		return res.Item.Id
	}
	filed, repointed := newTarget("dev-db"), newTarget("prod-db")
	aliasClient := aliases.NewClient(admin)
	alias, err := aliasClient.Create(ctx, "target", "global",
		aliases.WithValue("team.db"), aliases.WithDestinationId(filed))
	require.NoError(t, err)
	_, err = aliasClient.Create(ctx, "target", "global", aliases.WithValue("unlinked.db"))
	require.NoError(t, err)

	run := func(target string) (int, *cli.MockUi) {
		t.Helper()
		t.Setenv("HADD_TEST_AR_TOKEN", c1.UnprivilegedToken().Token)
		ui := cli.NewMockUi()
		cmd := &accessrequestscmd.Command{Command: base.NewCommand(ui), Func: "create"}
		return cmd.Run([]string{
			"-addr", c1.ApiAddrs()[0], "-token", "env://HADD_TEST_AR_TOKEN", "-keyring-type", "none",
			"-scope-id", projectId, "-target", target, "-justification", "incident 1", "-duration-seconds", "10m",
		}), ui
	}
	userRequests := accessrequests.NewClient(user)

	// An alias with no destination and an unknown one look the same.
	unlinkedCode, unlinked := run("unlinked.db")
	unknownCode, unknown := run("unknown.db")
	assert.NotZero(t, unlinkedCode)
	assert.Equal(t, unknownCode, unlinkedCode)
	assert.Equal(t, unknown.ErrorWriter.String(), unlinked.ErrorWriter.String())
	list, err := userRequests.List(ctx, projectId)
	require.NoError(t, err)
	require.Empty(t, list.Items)

	code, ui := run("team.db")
	require.Zero(t, code, ui.ErrorWriter.String())
	list, err = userRequests.List(ctx, projectId)
	require.NoError(t, err)
	require.Len(t, list.Items, 1)
	id := list.Items[0].Id
	wantGrants := []string{"ids=" + filed + ";type=target;actions=authorize-session"}
	assert.Equal(t, wantGrants, list.Items[0].Grants)

	_, err = aliasClient.Update(ctx, alias.Item.Id, alias.Item.Version, aliases.WithDestinationId(repointed))
	require.NoError(t, err)

	approverRequests := accessrequests.NewClient(admin)
	seen, err := approverRequests.Read(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, wantGrants, seen.Item.Grants, "approver view")

	// Read only what the approval writes: the alias calls above are audited too.
	log, err := os.Open(events.AllEvents.Name())
	require.NoError(t, err)
	defer log.Close()
	_, err = log.Seek(0, io.SeekEnd)
	require.NoError(t, err)

	approved, err := approverRequests.Approve(ctx, id, seen.Item.Version)
	require.NoError(t, err)
	assert.Equal(t, wantGrants, approved.Item.Grants)

	written, err := io.ReadAll(log)
	require.NoError(t, err)
	var records []string
	for _, line := range strings.Split(string(written), "\n") {
		if strings.Contains(line, "request_id="+id) {
			records = append(records, line)
		}
	}
	require.NotEmpty(t, records, "the approval must be audited")
	for _, line := range records {
		assert.Contains(t, line, filed)
		assert.NotContains(t, line, repointed)
		assert.NotContains(t, line, "team.db")
	}
}
