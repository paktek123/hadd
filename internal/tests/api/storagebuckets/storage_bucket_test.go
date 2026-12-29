// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package storagebuckets_test

import (
	"encoding/json"
	"testing"

	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/storagebuckets"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const canary = "canary-secret-value"

func TestStorageBuckets(t *testing.T) {
	tc := controller.NewTestController(t, nil)
	defer tc.Shutdown()
	ctx := tc.Context()
	client := tc.Client()
	client.SetToken(tc.Token().Token)
	org, proj := iam.TestScopes(t, tc.IamRepo(), iam.WithUserId(tc.Token().UserId))
	sbc := storagebuckets.NewClient(client)

	valid := func(opts ...storagebuckets.Option) []storagebuckets.Option {
		return append([]storagebuckets.Option{
			storagebuckets.WithPluginName("loopback"),
			storagebuckets.WithBucketName("default"),
			storagebuckets.WithWorkerFilter(`"a" in "/tags/type"`),
			storagebuckets.WithAttributes(map[string]any{"region": "r"}),
			storagebuckets.WithSecrets(map[string]any{"access_key_id": "id", "secret_access_key": canary}),
		}, opts...)
	}
	status := func(t *testing.T, err error) int {
		t.Helper()
		require.Error(t, err)
		apiErr := api.AsServerError(err)
		require.NotNil(t, apiErr, err.Error())
		assert.NotContains(t, apiErr.Error(), canary)
		return apiErr.Response().StatusCode()
	}
	noSecret := func(t *testing.T, item *storagebuckets.StorageBucket) {
		t.Helper()
		b, err := json.Marshal(item)
		require.NoError(t, err)
		assert.NotContains(t, string(b), canary)
		assert.Empty(t, item.Secrets)
		assert.NotEmpty(t, item.SecretsHmac)
	}

	t.Run("refused", func(t *testing.T) {
		_, err := sbc.Create(ctx, proj.PublicId, valid()...)
		assert.Equal(t, 400, status(t, err), "project scope")
		for name, opt := range map[string]storagebuckets.Option{
			"unknown plugin": storagebuckets.WithPluginName("nope"),
			"no key pair":    storagebuckets.WithSecrets(map[string]any{"secret_access_key": canary}),
			"role arn":       storagebuckets.WithAttributes(map[string]any{"role_arn": "arn"}),
		} {
			_, err = sbc.Create(ctx, org.PublicId, valid(opt)...)
			assert.Equal(t, 400, status(t, err), name)
		}
		anon := client.Clone()
		anon.SetToken("")
		_, err = storagebuckets.NewClient(anon).Create(ctx, org.PublicId, valid()...)
		assert.Contains(t, []int{401, 403}, status(t, err))
		// The plugin refuses a missing bucket. A caller who may not create one
		// is turned away before the plugin is asked.
		missing := valid(storagebuckets.WithBucketName("missing"))
		_, err = sbc.Create(ctx, org.PublicId, missing...)
		assert.Equal(t, 400, status(t, err))
		_, err = storagebuckets.NewClient(anon).Create(ctx, org.PublicId, missing...)
		assert.Contains(t, []int{401, 403}, status(t, err))
		got, err := sbc.List(ctx, "global", storagebuckets.WithRecursive(true))
		require.NoError(t, err)
		assert.Empty(t, got.Items)
	})

	created, err := sbc.Create(ctx, org.PublicId, valid(storagebuckets.WithName("one"))...)
	require.NoError(t, err)
	one := created.Item
	noSecret(t, one)
	assert.Equal(t, "plugin", one.Type)
	assert.EqualValues(t, 1, one.Version)
	require.NotNil(t, one.Plugin)
	assert.Equal(t, "loopback", one.Plugin.Name)
	created, err = sbc.Create(ctx, "global", valid(storagebuckets.WithName("two"))...)
	require.NoError(t, err)
	two := created.Item
	_, err = sbc.Create(ctx, org.PublicId, valid(storagebuckets.WithName("one"))...)
	assert.Equal(t, 400, status(t, err), "name taken")

	read, err := sbc.Read(ctx, one.Id)
	require.NoError(t, err)
	noSecret(t, read.Item)
	assert.Equal(t, "default", read.Item.BucketName)
	assert.Equal(t, "r", read.Item.Attributes["region"])
	assert.Contains(t, read.Item.AuthorizedActions, "delete")

	// The client follows the list token, so this pages one item at a time.
	list, err := sbc.List(ctx, "global", storagebuckets.WithRecursive(true), storagebuckets.WithPageSize(1))
	require.NoError(t, err)
	require.Len(t, list.Items, 2)
	for _, item := range list.Items {
		noSecret(t, item)
	}
	filtered, err := sbc.List(ctx, "global", storagebuckets.WithRecursive(true), storagebuckets.WithFilter(`"/item/name"=="one"`))
	require.NoError(t, err)
	require.Len(t, filtered.Items, 1)
	assert.Equal(t, one.Id, filtered.Items[0].Id)

	updated, err := sbc.Update(ctx, one.Id, one.Version,
		storagebuckets.WithDescription("d"),
		storagebuckets.WithWorkerFilter(`"b" in "/tags/type"`),
		storagebuckets.WithAttributes(map[string]any{"extra": "x"}),
		storagebuckets.WithSecrets(map[string]any{"access_key_id": "id2", "secret_access_key": canary + "2"}))
	require.NoError(t, err)
	noSecret(t, updated.Item)
	assert.Equal(t, "d", updated.Item.Description)
	assert.Equal(t, "x", updated.Item.Attributes["extra"])
	assert.Equal(t, "r", updated.Item.Attributes["region"])
	assert.NotEqual(t, one.SecretsHmac, updated.Item.SecretsHmac)

	_, err = sbc.Update(ctx, one.Id, one.Version, storagebuckets.WithDescription("stale"))
	assert.Equal(t, 404, status(t, err))
	_, err = sbc.Update(ctx, one.Id, updated.Item.Version,
		storagebuckets.WithSecrets(map[string]any{"access_key_id": "only"}))
	assert.Equal(t, 400, status(t, err))

	_, err = sbc.Delete(ctx, two.Id)
	require.NoError(t, err)
	_, err = sbc.Read(ctx, two.Id)
	assert.Equal(t, 404, status(t, err))

	refreshed, err := sbc.List(ctx, "global", storagebuckets.WithRecursive(true), storagebuckets.WithListToken(list.ListToken))
	require.NoError(t, err)
	assert.Equal(t, []string{two.Id}, refreshed.RemovedIds)
	require.NotEmpty(t, refreshed.Items)
	assert.Equal(t, one.Id, refreshed.Items[0].Id)
}
