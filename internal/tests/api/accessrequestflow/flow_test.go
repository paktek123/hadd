// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package accessrequestflow_test drives the access request lifecycle end to
// end against a test controller and worker.
package accessrequestflow_test

import (
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api/accessrequests"
	"github.com/paktek123/hadd/api/accounts"
	"github.com/paktek123/hadd/api/authmethods"
	"github.com/paktek123/hadd/api/roles"
	"github.com/paktek123/hadd/api/scopes"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/api/users"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/daemon/worker"
	"github.com/paktek123/hadd/internal/tests/helper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/tcp"
)

func TestAccessRequestGivesSessionAccessOnlyAfterApproval(t *testing.T) {
	logger := hclog.New(&hclog.LoggerOptions{Name: t.Name(), Level: hclog.Error})
	conf, err := config.DevController()
	require.NoError(t, err)
	conf.AccessRequests = &config.AccessRequestsConfig{Enabled: true, MaxTTL: time.Hour}
	c1 := controller.NewTestController(t, &controller.TestControllerOpts{
		Config:                 conf,
		InitialResourcesSuffix: "1234567890",
		Logger:                 logger.Named("c1"),
		WorkerRPCGracePeriod:   helper.DefaultControllerRPCGracePeriod,
	})
	helper.ExpectWorkers(t, c1)
	w1 := worker.NewTestWorker(t, &worker.TestWorkerOpts{
		WorkerAuthKms:    c1.Config().WorkerAuthKms,
		InitialUpstreams: c1.ClusterAddrs(),
		Logger:           logger.Named("w1"),
		SuccessfulControllerRPCGracePeriodDuration: helper.DefaultControllerRPCGracePeriod,
		Name: "w1",
	})
	helper.ExpectWorkers(t, c1, w1)
	ctx := c1.Context()

	admin := c1.Client().Clone()
	admin.SetToken(c1.Token().Token)
	// A new user that holds no grants of its own beyond the defaults.
	authMethodId := c1.Token().AuthMethodId
	// A throwaway test password.
	const password = "test-password-1234"
	account, err := accounts.NewClient(admin).Create(ctx, authMethodId,
		accounts.WithPasswordAccountLoginName("requester"), accounts.WithPasswordAccountPassword(password))
	require.NoError(t, err)
	userClient := users.NewClient(admin)
	newUser, err := userClient.Create(ctx, "global", users.WithName("requester"))
	require.NoError(t, err)
	_, err = userClient.AddAccounts(ctx, newUser.Item.Id, newUser.Item.Version, []string{account.Item.Id})
	require.NoError(t, err)
	login, err := authmethods.NewClient(c1.Client()).Authenticate(ctx, authMethodId, "login",
		map[string]any{"login_name": "requester", "password": password})
	require.NoError(t, err)
	userToken, err := login.GetAuthToken()
	require.NoError(t, err)
	user := c1.Client().Clone()
	user.SetToken(userToken.Token)

	// A new project, so that none of the dev resources' broad grants apply.
	scopeClient := scopes.NewClient(admin)
	org, err := scopeClient.Create(ctx, "global", scopes.WithName("flow-org"))
	require.NoError(t, err)
	project, err := scopeClient.Create(ctx, org.Item.Id, scopes.WithName("flow-project"), scopes.WithSkipDefaultRoleCreation(true))
	require.NoError(t, err)
	projectId := project.Item.Id
	target, err := targets.NewClient(admin).Create(ctx, "tcp", projectId,
		targets.WithName("flow-target"), targets.WithAddress("127.0.0.1"), targets.WithTcpTargetDefaultPort(22))
	require.NoError(t, err)
	targetId := target.Item.Id
	roleClient := roles.NewClient(admin)

	// addRole gives principal the grants in the project.
	addRole := func(name, principal string, grants ...string) {
		t.Helper()
		role, err := roleClient.Create(ctx, projectId, roles.WithName(name))
		require.NoError(t, err)
		added, err := roleClient.AddPrincipals(ctx, role.Item.Id, role.Item.Version, []string{principal})
		require.NoError(t, err)
		_, err = roleClient.AddGrants(ctx, role.Item.Id, added.Item.Version, grants)
		require.NoError(t, err)
	}
	addRole("requesters", newUser.Item.Id, "ids=*;type=access-request;actions=create,read,list")
	// Approval needs an explicit grant, a wildcard never counts.
	addRole("approvers", c1.Token().UserId,
		"ids=*;type=access-request;actions=approve,read,list",
		"ids=*;type=*;actions=*")

	// The dev resources let every authenticated user connect to any target.
	// Remove that, so that only an approved request can.
	all, err := roleClient.List(ctx, "global", roles.WithRecursive(true))
	require.NoError(t, err)
	for _, r := range all.Items {
		if r.Name != "Authenticated User Grants" {
			continue
		}
		read, err := roleClient.Read(ctx, r.Id)
		require.NoError(t, err)
		_, err = roleClient.RemovePrincipals(ctx, r.Id, read.Item.Version, []string{"u_auth"})
		require.NoError(t, err)
	}

	userTargets := targets.NewClient(user)
	_, err = userTargets.AuthorizeSession(ctx, targetId)
	require.Error(t, err, "no access before a request")

	requests := accessrequests.NewClient(user)
	created, err := requests.Create(ctx, projectId,
		accessrequests.WithJustification("incident 1"),
		accessrequests.WithGrants([]string{"ids=" + targetId + ";actions=authorize-session"}),
		accessrequests.WithDurationSeconds(600))
	require.NoError(t, err)
	assert.Equal(t, "pending", created.Item.State)

	_, err = userTargets.AuthorizeSession(ctx, targetId)
	require.Error(t, err, "a pending request gives nothing")
	_, err = requests.Approve(ctx, created.Item.Id, created.Item.Version)
	require.Error(t, err, "the requester cannot approve")

	approved, err := accessrequests.NewClient(admin).Approve(ctx, created.Item.Id, created.Item.Version)
	require.NoError(t, err)
	assert.Equal(t, "approved", approved.Item.State)

	sess, err := userTargets.AuthorizeSession(ctx, targetId)
	require.NoError(t, err, "an approved request gives the access")
	authz, err := sess.GetSessionAuthorization()
	require.NoError(t, err)
	assert.NotEmpty(t, authz.SessionId)
}
