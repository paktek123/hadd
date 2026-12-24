// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package runbookflow_test drives runbook definitions end to end against a
// test controller with the SDK.
package runbookflow_test

import (
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api/roles"
	"github.com/paktek123/hadd/api/runbooks"
	"github.com/paktek123/hadd/api/scopes"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunbookDefinitionLifecycle(t *testing.T) {
	conf, err := config.DevController()
	require.NoError(t, err)
	tc := controller.NewTestController(t, &controller.TestControllerOpts{
		Config: conf,
		Logger: hclog.New(&hclog.LoggerOptions{Name: t.Name(), Level: hclog.Error}),
	})
	ctx := tc.Context()
	admin := tc.Client().Clone()
	token := tc.Token()
	admin.SetToken(token.Token)

	scopeClient := scopes.NewClient(admin)
	org, err := scopeClient.Create(ctx, "global", scopes.WithName("runbook-org"))
	require.NoError(t, err)
	project, err := scopeClient.Create(ctx, org.Item.Id, scopes.WithName("runbook-project"))
	require.NoError(t, err)
	projectId := project.Item.Id

	client := runbooks.NewClient(admin)
	item := &runbooks.Runbook{
		ScopeId:     projectId,
		Name:        "restart-service",
		Interpreter: "sh",
		CommitSha:   "0123456789abcdef0123456789abcdef01234567",
		ScriptPath:  "scripts/restart.sh",
	}

	// Runbooks are opt-in: the wildcard type grant of the project's admin role
	// does not cover them.
	_, err = client.Create(ctx, item)
	require.Error(t, err, "a wildcard type grant must not allow create")

	roleClient := roles.NewClient(admin)
	role, err := roleClient.Create(ctx, projectId, roles.WithName("runbook-editors"))
	require.NoError(t, err)
	added, err := roleClient.AddPrincipals(ctx, role.Item.Id, role.Item.Version, []string{token.UserId})
	require.NoError(t, err)
	_, err = roleClient.AddGrants(ctx, role.Item.Id, added.Item.Version, []string{
		"type=runbook;actions=create,list",
		"ids=*;type=runbook;actions=read,update,delete",
	})
	require.NoError(t, err)

	created, err := client.Create(ctx, item)
	require.NoError(t, err)
	assert.EqualValues(t, 1, created.Item.Version)
	id := created.Item.Id

	read, err := client.Read(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, item.CommitSha, read.Item.CommitSha)
	assert.Equal(t, item.ScriptPath, read.Item.ScriptPath)

	list, err := client.List(ctx, projectId)
	require.NoError(t, err)
	require.Len(t, list.Items, 1)
	assert.Equal(t, id, list.Items[0].Id)

	change := *item
	change.Version = created.Item.Version
	change.CommitSha = "89abcdef0123456789abcdef0123456789abcdef"
	updated, err := client.Update(ctx, id, &change)
	require.NoError(t, err)
	assert.EqualValues(t, 2, updated.Item.Version)
	assert.Equal(t, change.CommitSha, updated.Item.CommitSha)
	_, err = client.Update(ctx, id, &change)
	require.Error(t, err, "a stale version is refused")

	_, err = client.Delete(ctx, id)
	require.NoError(t, err)
	_, err = client.Read(ctx, id)
	require.Error(t, err)
}
