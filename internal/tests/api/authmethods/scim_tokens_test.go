// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authmethods_test

import (
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api/authmethods"
	"github.com/paktek123/hadd/api/authtokens"
	"github.com/paktek123/hadd/api/roles"
	"github.com/paktek123/hadd/internal/auth/ldap"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestScimTokens creates, uses and revokes a SCIM token over HTTP and checks
// who may do it and what reaches the audit log.
func TestScimTokens(t *testing.T) {
	eventConfig := event.TestEventerConfig(t, "TestScimTokens", event.TestWithAuditSink(t), event.TestWithObservationSink(t))
	lock := &sync.Mutex{}
	require.NoError(t, event.InitSysEventer(hclog.New(&hclog.LoggerOptions{Mutex: lock, Name: "test"}), lock, "TestScimTokens", event.WithEventerConfig(&eventConfig.EventerConfig)))
	conf, err := config.DevController()
	require.NoError(t, err)
	conf.Eventing = &eventConfig.EventerConfig
	conf.Controller.ScimPublicUrl = "https://hadd.example.com"
	tc := controller.NewTestController(t, &controller.TestControllerOpts{Config: conf})
	defer tc.Shutdown()
	ctx := tc.Context()

	wrapper, err := tc.Kms().GetWrapper(ctx, "global", kms.KeyPurposeDatabase)
	require.NoError(t, err)
	am := ldap.TestAuthMethod(t, tc.DbConn(), wrapper, "global", []string{"ldaps://ldap.example.com"})

	admin := tc.Client().Clone()
	admin.SetToken(tc.Token().Token)
	methods := authmethods.NewClient(admin)

	// actions=* does not include the SCIM actions.
	_, err = methods.CreateScimToken(ctx, am.PublicId, 0)
	require.ErrorContains(t, err, "PermissionDenied")
	_, err = methods.ListScimTokens(ctx, am.PublicId)
	require.ErrorContains(t, err, "PermissionDenied")
	require.ErrorContains(t, methods.RevokeScimToken(ctx, am.PublicId, "scimt_1234567890"), "PermissionDenied")
	require.ErrorContains(t, methods.UpdateScimSource(ctx, am.PublicId, false), "PermissionDenied")

	rolesClient := roles.NewClient(admin)
	role, err := rolesClient.Create(ctx, "global")
	require.NoError(t, err)
	me, err := authtokens.NewClient(admin).Read(ctx, tc.Token().Id)
	require.NoError(t, err)
	withPrincipal, err := rolesClient.AddPrincipals(ctx, role.Item.Id, role.Item.Version, []string{me.Item.UserId})
	require.NoError(t, err)
	_, err = rolesClient.AddGrants(ctx, role.Item.Id, withPrincipal.Item.Version,
		[]string{"ids=*;type=auth-method;actions=create-scim-token,list-scim-tokens,revoke-scim-token,update-scim-source"})
	require.NoError(t, err)

	empty, err := methods.ListScimTokens(ctx, am.PublicId)
	require.NoError(t, err)
	assert.Empty(t, empty.Tokens)
	assert.Empty(t, empty.BaseUrl)

	_, err = methods.CreateScimToken(ctx, tc.Server().DevPasswordAuthMethodId, 0)
	assert.ErrorContains(t, err, "OIDC or LDAP")

	require.NoError(t, os.WriteFile(eventConfig.AuditEvents.Name(), nil, 0o600))
	first, err := methods.CreateScimToken(ctx, am.PublicId, 0)
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now().Add(90*24*time.Hour), first.ExpirationTime, time.Hour)
	require.True(t, strings.HasPrefix(first.BaseUrl, "https://hadd.example.com/scim/v2/"), first.BaseUrl)
	second, err := methods.CreateScimToken(ctx, am.PublicId, time.Hour)
	require.NoError(t, err)
	assert.Equal(t, first.BaseUrl, second.BaseUrl, "an auth method has one source")
	assert.NotEqual(t, first.Token, second.Token)
	assert.Contains(t, first.GetResponse().Body.String(), first.Token)

	use := func(token string) int {
		req, err := http.NewRequestWithContext(ctx, "GET",
			tc.ApiAddrs()[0]+strings.TrimPrefix(first.BaseUrl, "https://hadd.example.com")+"/Users", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		return resp.StatusCode
	}
	assert.Equal(t, http.StatusOK, use(first.Token))

	require.NoError(t, methods.RevokeScimToken(ctx, am.PublicId, first.TokenId))
	assert.Equal(t, http.StatusUnauthorized, use(first.Token), "revocation is immediate")
	assert.Equal(t, http.StatusOK, use(second.Token))
	assert.ErrorContains(t, methods.RevokeScimToken(ctx, am.PublicId, first.TokenId), "NotFound")

	// A token can only be revoked through the auth method it belongs to.
	other := ldap.TestAuthMethod(t, tc.DbConn(), wrapper, "global", []string{"ldaps://other.example.com"})
	assert.ErrorContains(t, methods.RevokeScimToken(ctx, other.PublicId, second.TokenId), "NotFound")
	assert.Equal(t, http.StatusOK, use(second.Token))

	list, err := methods.ListScimTokens(ctx, am.PublicId)
	require.NoError(t, err)
	assert.Equal(t, first.BaseUrl, list.BaseUrl)
	require.Len(t, list.Tokens, 2)
	for _, tok := range list.Tokens {
		assert.Equal(t, tok.Id == first.TokenId, !tok.RevokedTime.IsZero(), tok.Id)
	}
	assert.NotContains(t, list.GetResponse().Body.String(), "hscim_")

	// Refusing users SCIM did not provision is on by default. It can be turned
	// off, before there is a token too, and revoking tokens does not change it.
	assert.True(t, list.RequireProvisionedUsers)
	require.NoError(t, methods.UpdateScimSource(ctx, am.PublicId, false))
	list, err = methods.ListScimTokens(ctx, am.PublicId)
	require.NoError(t, err)
	assert.False(t, list.RequireProvisionedUsers)
	require.NoError(t, methods.UpdateScimSource(ctx, am.PublicId, true))
	list, err = methods.ListScimTokens(ctx, am.PublicId)
	require.NoError(t, err)
	assert.True(t, list.RequireProvisionedUsers)
	require.NoError(t, methods.UpdateScimSource(ctx, other.PublicId, false))
	list, err = methods.ListScimTokens(ctx, other.PublicId)
	require.NoError(t, err)
	assert.False(t, list.RequireProvisionedUsers)
	assert.Empty(t, list.Tokens)

	audit, err := os.ReadFile(eventConfig.AuditEvents.Name())
	require.NoError(t, err)
	assert.Contains(t, string(audit), "create-scim-token")
	assert.Contains(t, string(audit), "revoke-scim-token")
	assert.Contains(t, string(audit), "update-scim-source")
	assert.Contains(t, string(audit), first.TokenId)
	all, err := os.ReadFile(eventConfig.AllEvents.Name())
	require.NoError(t, err)
	for _, token := range []string{first.Token, second.Token} {
		assert.NotContains(t, string(audit), strings.TrimPrefix(token, "hscim_"))
		assert.NotContains(t, string(all), strings.TrimPrefix(token, "hscim_"))
	}
}
