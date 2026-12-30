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

type review struct {
	Id            string `json:"id"`
	ScopeId       string `json:"scope_id"`
	TargetId      string `json:"target_id"`
	RequesterId   string `json:"requester_id"`
	Command       string `json:"command"`
	CommandMasked bool   `json:"command_masked"`
}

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

	call := func(method, path string, query map[string]string, out any) error {
		var body any
		if method == "POST" {
			body = map[string]any{}
		}
		req, err := admin.NewRequest(ctx, method, path, body)
		require.NoError(t, err)
		q := req.URL.Query()
		for k, v := range query {
			q.Set(k, v)
		}
		req.URL.RawQuery = q.Encode()
		resp, err := admin.Do(req)
		require.NoError(t, err)
		apiErr, err := resp.Decode(out)
		require.NoError(t, err)
		if apiErr != nil {
			return fmt.Errorf("%d %s: %s", resp.HttpResponse().StatusCode, apiErr.Kind, apiErr.Message)
		}
		return nil
	}
	list := func() ([]review, error) {
		var out struct {
			Items []review `json:"items"`
		}
		err := call("GET", "guardrail-reviews", map[string]string{"scope_id": projectId}, &out)
		return out.Items, err
	}
	forbidden := func(t *testing.T) {
		t.Helper()
		_, err := list()
		require.ErrorContains(t, err, "PermissionDenied")
		var got review
		require.ErrorContains(t, call("GET", "guardrail-reviews/grrv_1", nil, &got), "PermissionDenied")
		assert.Empty(t, got.Command)
		require.ErrorContains(t, call("POST", "guardrail-reviews/grrv_1:approve", nil, &got), "PermissionDenied")
		require.ErrorContains(t, call("POST", "guardrail-reviews/grrv_1:deny", nil, &got), "PermissionDenied")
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

	var got review
	require.NoError(t, call("GET", "guardrail-reviews/grrv_1", nil, &got))
	assert.Equal(t, "systemctl restart app", got.Command)
	assert.Equal(t, requester.PublicId, got.RequesterId)
	assert.False(t, got.CommandMasked)

	var masked review
	require.NoError(t, call("GET", "guardrail-reviews/grrv_masked", nil, &masked))
	assert.True(t, masked.CommandMasked)
	assert.NotContains(t, masked.Command, "AKIAIOSFODNN7EXAMPLE")

	var none struct{}
	require.ErrorContains(t, call("POST", "guardrail-reviews/grrv_masked:approve", nil, &none), "masked")
	require.ErrorContains(t, call("POST", "guardrail-reviews/grrv_own:approve", nil, &none), "PermissionDenied")
	require.NoError(t, call("POST", "guardrail-reviews/grrv_masked:deny", nil, &none))
	require.NoError(t, call("POST", "guardrail-reviews/grrv_1:approve", nil, &none))
	require.ErrorContains(t, call("POST", "guardrail-reviews/grrv_1:deny", nil, &none), "PermissionDenied")

	b, err := reviewdb.Bind("rule_1", target.Item.Id, requester.PublicId, []byte("systemctl restart app"))
	require.NoError(t, err)
	used, err := reviews.Consume(ctx, b)
	require.NoError(t, err)
	assert.Equal(t, "grrv_1", used)
}
