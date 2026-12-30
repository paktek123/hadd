// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api/authmethods"
	"github.com/paktek123/hadd/api/authtokens"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/auth/mfa/mfastore"
	"github.com/paktek123/hadd/internal/auth/mfa/totp"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/daemon/worker"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/tests/helper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	_ "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/tcp"
)

// TestStepUpMfa checks that a target which needs a recent second factor
// authorizes a session only for a token that was issued with one.
func TestStepUpMfa(t *testing.T) {
	logger := hclog.New(&hclog.LoggerOptions{Name: t.Name(), Level: hclog.Error})
	conf, err := config.DevController()
	require.NoError(t, err)
	tc := controller.NewTestController(t, &controller.TestControllerOpts{
		Config:                 conf,
		InitialResourcesSuffix: "1234567890",
		Logger:                 logger.Named("c1"),
		WorkerRPCGracePeriod:   helper.DefaultControllerRPCGracePeriod,
	})
	helper.ExpectWorkers(t, tc)
	w1 := worker.NewTestWorker(t, &worker.TestWorkerOpts{
		WorkerAuthKms:    tc.Config().WorkerAuthKms,
		InitialUpstreams: tc.ClusterAddrs(),
		Logger:           logger.Named("w1"),
		SuccessfulControllerRPCGracePeriodDuration: helper.DefaultControllerRPCGracePeriod,
		Name: "w1",
	})
	helper.ExpectWorkers(t, tc, w1)
	ctx := tc.Context()

	// The token of this client was issued for a password alone.
	admin := tc.Client()
	admin.SetToken(tc.Token().Token)
	client := targets.NewClient(admin)
	const id = "ttcp_1234567890"
	tgt, err := client.Read(ctx, id)
	require.NoError(t, err)
	assert.Zero(t, tgt.Item.MfaMaxAgeSeconds)

	_, err = client.Update(ctx, id, tgt.Item.Version, targets.WithMfaMaxAgeSeconds(43201))
	require.ErrorContains(t, err, "43200")

	updated, err := client.Update(ctx, id, tgt.Item.Version, targets.WithMfaMaxAgeSeconds(600))
	require.NoError(t, err)
	assert.EqualValues(t, 600, updated.Item.MfaMaxAgeSeconds)
	assert.Equal(t, tgt.Item.Version+1, updated.Item.Version)
	read, err := client.Read(ctx, id)
	require.NoError(t, err)
	assert.EqualValues(t, 600, read.Item.MfaMaxAgeSeconds)
	list, err := client.List(ctx, read.Item.ScopeId, targets.WithFilter(`"/item/mfa_max_age_seconds" == 600`))
	require.NoError(t, err)
	require.Len(t, list.Items, 1)
	assert.EqualValues(t, 600, list.Items[0].MfaMaxAgeSeconds)

	const refused = "needs a recent second factor"
	_, err = client.AuthorizeSession(ctx, id)
	require.ErrorContains(t, err, refused)

	// Sign in with a second factor.
	rw := db.New(tc.DbConn())
	factors, err := mfastore.NewRepository(ctx, rw, rw, tc.Kms())
	require.NoError(t, err)
	account := tc.Server().DevPasswordAccountId
	secret, err := factors.StartEnrolment(ctx, account)
	require.NoError(t, err)
	code, err := totp.Code(secret, time.Now())
	require.NoError(t, err)
	recovery, err := factors.Confirm(ctx, account, code)
	require.NoError(t, err)
	methods := authmethods.NewClient(tc.Client())
	methodId := tc.Server().DevPasswordAuthMethodId
	first, err := methods.Authenticate(ctx, methodId, "login", map[string]any{
		"login_name": tc.Server().DevLoginName, "password": tc.Server().DevPassword,
	})
	require.NoError(t, err)
	second, err := methods.Authenticate(ctx, methodId, "mfa", map[string]any{
		"challenge": first.Attributes["challenge"], "recovery_code": recovery[0],
	})
	require.NoError(t, err)
	token := new(authtokens.AuthToken)
	require.NoError(t, json.Unmarshal(second.GetRawAttributes(), token))
	stepped := tc.Client().Clone()
	stepped.SetToken(token.Token)
	steppedTargets := targets.NewClient(stepped)

	_, err = steppedTargets.AuthorizeSession(ctx, id)
	require.NoError(t, err)

	// The verification grows too old for a short requirement.
	current, err := client.Update(ctx, id, updated.Item.Version, targets.WithMfaMaxAgeSeconds(1))
	require.NoError(t, err)
	time.Sleep(2 * time.Second)
	_, err = steppedTargets.AuthorizeSession(ctx, id)
	require.ErrorContains(t, err, refused)

	// It stops counting when the factor is removed.
	current, err = client.Update(ctx, id, current.Item.Version, targets.WithMfaMaxAgeSeconds(600))
	require.NoError(t, err)
	_, err = steppedTargets.AuthorizeSession(ctx, id)
	require.NoError(t, err)
	removed, err := factors.Remove(ctx, account)
	require.NoError(t, err)
	require.True(t, removed)
	_, err = steppedTargets.AuthorizeSession(ctx, id)
	require.ErrorContains(t, err, refused)

	// Another change leaves the requirement; removing it lets the password
	// token in again.
	current, err = client.Update(ctx, id, current.Item.Version, targets.WithDescription("still protected"))
	require.NoError(t, err)
	assert.EqualValues(t, 600, current.Item.MfaMaxAgeSeconds)
	current, err = client.Update(ctx, id, current.Item.Version, targets.DefaultMfaMaxAgeSeconds())
	require.NoError(t, err)
	assert.Zero(t, current.Item.MfaMaxAgeSeconds)
	_, err = client.AuthorizeSession(ctx, id)
	require.NoError(t, err)

	// A new target can have the requirement from the start.
	created, err := client.Create(ctx, "tcp", current.Item.ScopeId, targets.WithName("protected"),
		targets.WithTcpTargetDefaultPort(22), targets.WithAddress("127.0.0.1"), targets.WithMfaMaxAgeSeconds(60))
	require.NoError(t, err)
	assert.EqualValues(t, 60, created.Item.MfaMaxAgeSeconds)
	_, err = client.AuthorizeSession(ctx, created.Item.Id)
	require.ErrorContains(t, err, refused)
}
