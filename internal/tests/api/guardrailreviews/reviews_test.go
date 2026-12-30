// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package guardrailreviews_test drives the command review API end to end
// against a test controller.
package guardrailreviews_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/guardrailreviews"
	"github.com/paktek123/hadd/api/roles"
	"github.com/paktek123/hadd/api/scopes"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	_ "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/tcp"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/guardrails/reviewdb"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGuardrailReviewApi(t *testing.T) {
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
	org, err := scopeClient.Create(ctx, "global", scopes.WithName("review-org"))
	require.NoError(t, err)
	project, err := scopeClient.Create(ctx, org.Item.Id, scopes.WithName("review-project"))
	require.NoError(t, err)
	projectId := project.Item.Id
	target, err := targets.NewClient(admin).Create(ctx, "tcp", projectId,
		targets.WithName("box"), targets.WithTcpTargetDefaultPort(22), targets.WithAddress("127.0.0.1"))
	require.NoError(t, err)

	rw := db.New(tc.DbConn())
	iamRepo, err := iam.NewRepository(ctx, rw, rw, tc.Kms())
	require.NoError(t, err)
	u, err := iam.NewUser(ctx, "global")
	require.NoError(t, err)
	requester, err := iamRepo.CreateUser(ctx, u)
	require.NoError(t, err)
	reviews, err := reviewdb.New(rw, rw)
	require.NoError(t, err)
	commands, err := reviewdb.NewCommandStore(rw, rw, tc.Kms())
	require.NoError(t, err)
	open := func(id, requesterId, command string) {
		b, err := reviewdb.Bind("rule_1", target.Item.Id, requesterId, []byte(command))
		require.NoError(t, err)
		_, _, err = reviews.Open(ctx, b, id, time.Hour)
		require.NoError(t, err)
		require.NoError(t, commands.Keep(ctx, id, []byte(command)))
	}
	open("grrv_1", requester.PublicId, "systemctl restart app")
	open("grrv_masked", requester.PublicId, "deploy AKIAIOSFODNN7EXAMPLE")
	open("grrv_own", token.UserId, "uptime")

	client := guardrailreviews.NewClient(admin)
	// message holds the status and message of an API error.
	message := func(err error) error {
		if apiErr := api.AsServerError(err); apiErr != nil {
			return fmt.Errorf("%d %s: %s", apiErr.Response().HttpResponse().StatusCode, apiErr.Kind, apiErr.Message)
		}
		return err
	}
	list := func() ([]*guardrailreviews.Review, error) {
		out, err := client.List(ctx, projectId)
		if err != nil {
			return nil, message(err)
		}
		return out.Items, nil
	}
	read := func(id string) (*guardrailreviews.Review, error) {
		out, err := client.Read(ctx, id)
		if err != nil {
			return &guardrailreviews.Review{}, message(err)
		}
		return out.Item, nil
	}
	approve := func(id string) error { _, err := client.Approve(ctx, id); return message(err) }
	deny := func(id string) error { _, err := client.Deny(ctx, id); return message(err) }
	forbidden := func(t *testing.T) {
		t.Helper()
		_, err := list()
		require.ErrorContains(t, err, "PermissionDenied")
		got, err := read("grrv_1")
		require.ErrorContains(t, err, "PermissionDenied")
		assert.Empty(t, got.Command)
		require.ErrorContains(t, approve("grrv_1"), "PermissionDenied")
		require.ErrorContains(t, deny("grrv_1"), "PermissionDenied")
	}

	// The wildcard type grant of the project's admin role does not cover
	// command reviews.
	forbidden(t)

	roleClient := roles.NewClient(admin)
	role, err := roleClient.Create(ctx, projectId, roles.WithName("reviewers"))
	require.NoError(t, err)
	added, err := roleClient.AddPrincipals(ctx, role.Item.Id, role.Item.Version, []string{token.UserId})
	require.NoError(t, err)
	_, err = roleClient.AddGrants(ctx, role.Item.Id, added.Item.Version, []string{
		"type=guardrail-review;actions=list",
		"ids=*;type=guardrail-review;actions=read,approve,deny",
	})
	require.NoError(t, err)

	items, err := list()
	require.NoError(t, err)
	require.Len(t, items, 3)
	assert.Equal(t, "grrv_1", items[0].Id)
	assert.Equal(t, target.Item.Id, items[0].TargetId)
	assert.Empty(t, items[0].Command, "a list shows no command")

	got, err := read("grrv_1")
	require.NoError(t, err)
	assert.Equal(t, "systemctl restart app", got.Command)
	assert.Equal(t, requester.PublicId, got.RequesterId)
	assert.False(t, got.CommandMasked)
	assert.False(t, got.ExpireTime.IsZero())

	masked, err := read("grrv_masked")
	require.NoError(t, err)
	assert.True(t, masked.CommandMasked)
	assert.NotContains(t, masked.Command, "AKIAIOSFODNN7EXAMPLE")

	require.ErrorContains(t, approve("grrv_masked"), "masked")
	require.ErrorContains(t, approve("grrv_own"), "PermissionDenied")
	require.NoError(t, deny("grrv_masked"))
	require.NoError(t, approve("grrv_1"))
	require.ErrorContains(t, deny("grrv_1"), "PermissionDenied")

	b, err := reviewdb.Bind("rule_1", target.Item.Id, requester.PublicId, []byte("systemctl restart app"))
	require.NoError(t, err)
	used, err := reviews.Consume(ctx, b)
	require.NoError(t, err)
	assert.Equal(t, "grrv_1", used)
}
