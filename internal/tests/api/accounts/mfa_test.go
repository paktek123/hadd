// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accounts_test

import (
	"encoding/base32"
	"encoding/json"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/api/accounts"
	"github.com/paktek123/hadd/api/authmethods"
	"github.com/paktek123/hadd/api/authtokens"
	"github.com/paktek123/hadd/api/roles"
	"github.com/paktek123/hadd/internal/auth/mfa/totp"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMfaEnrolment drives enrolment and removal over HTTP and checks who may
// do it and what reaches the audit log.
func TestMfaEnrolment(t *testing.T) {
	eventConfig := event.TestEventerConfig(t, "TestMfaEnrolment", event.TestWithAuditSink(t))
	lock := &sync.Mutex{}
	require.NoError(t, event.InitSysEventer(hclog.New(&hclog.LoggerOptions{Mutex: lock, Name: "test"}), lock, "TestMfaEnrolment", event.WithEventerConfig(&eventConfig.EventerConfig)))
	tcConfig, err := config.DevController()
	require.NoError(t, err)
	tcConfig.Eventing = &eventConfig.EventerConfig
	tc := controller.NewTestController(t, &controller.TestControllerOpts{Config: tcConfig})
	defer tc.Shutdown()
	ctx := tc.Context()
	methodId := tc.Server().DevPasswordAuthMethodId
	id := tc.Server().DevUnprivilegedPasswordAccountId
	const pw = "passpass"
	login := map[string]any{"login_name": "user", "password": pw}

	first, err := authmethods.NewClient(tc.Client()).Authenticate(ctx, methodId, "login", login)
	require.NoError(t, err)
	token := new(authtokens.AuthToken)
	require.NoError(t, json.Unmarshal(first.GetRawAttributes(), token))
	userClient := tc.Client().Clone()
	userClient.SetToken(token.Token)
	user := accounts.NewClient(userClient)

	admin := tc.Client().Clone()
	admin.SetToken(tc.Token().Token)
	_, err = accounts.NewClient(admin).StartMfaEnrolment(ctx, id, pw)
	assert.ErrorContains(t, err, "PermissionDenied", "only the owner may enrol")

	require.NoError(t, os.WriteFile(eventConfig.AuditEvents.Name(), nil, 0o600))
	_, err = user.StartMfaEnrolment(ctx, id, "wrong-password")
	assert.ErrorContains(t, err, "not accepted")

	enrolment, err := user.StartMfaEnrolment(ctx, id, pw)
	require.NoError(t, err)
	assert.Contains(t, enrolment.Url, "otpauth://totp/hadd:user?")
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrolment.Secret)
	require.NoError(t, err)
	code, err := totp.Code(secret, time.Now())
	require.NoError(t, err)
	recovery, err := user.ConfirmMfaEnrolment(ctx, id, pw, code)
	require.NoError(t, err)
	require.NotEmpty(t, recovery)

	_, err = user.StartMfaEnrolment(ctx, id, pw)
	assert.ErrorContains(t, err, "already enrolled")
	next, err := authmethods.NewClient(tc.Client()).Authenticate(ctx, methodId, "login", login)
	require.NoError(t, err)
	assert.Equal(t, true, next.Attributes["mfa_required"])

	assert.Error(t, user.RemoveMfa(ctx, id, pw, "", ""), "a password alone does not remove it")
	assert.ErrorContains(t, user.RemoveMfa(ctx, id, pw, "", "aaaaa-aaaaa"), "not accepted")
	assert.ErrorContains(t, user.RemoveMfa(ctx, id, "wrong-password", "", recovery[0]), "not accepted")
	require.NoError(t, user.RemoveMfa(ctx, id, pw, "", recovery[0]))
	next, err = authmethods.NewClient(tc.Client()).Authenticate(ctx, methodId, "login", login)
	require.NoError(t, err)
	assert.NotContains(t, next.Attributes, "mfa_required")

	// An admin's actions=* does not include reset-mfa; a grant naming it does.
	enrolment2, err := user.StartMfaEnrolment(ctx, id, pw)
	require.NoError(t, err)
	secret, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrolment2.Secret)
	require.NoError(t, err)
	code, err = totp.Code(secret, time.Now())
	require.NoError(t, err)
	_, err = user.ConfirmMfaEnrolment(ctx, id, pw, code)
	require.NoError(t, err)

	adminAccounts := accounts.NewClient(admin)
	assert.ErrorContains(t, adminAccounts.ResetMfa(ctx, id), "PermissionDenied")
	assert.ErrorContains(t, user.ResetMfa(ctx, id), "PermissionDenied")

	rolesClient := roles.NewClient(admin)
	role, err := rolesClient.Create(ctx, "global")
	require.NoError(t, err)
	me, err := authtokens.NewClient(admin).Read(ctx, tc.Token().Id)
	require.NoError(t, err)
	withPrincipal, err := rolesClient.AddPrincipals(ctx, role.Item.Id, role.Item.Version, []string{me.Item.UserId})
	require.NoError(t, err)
	_, err = rolesClient.AddGrants(ctx, role.Item.Id, withPrincipal.Item.Version, []string{"ids=*;type=account;actions=reset-mfa"})
	require.NoError(t, err)
	require.NoError(t, adminAccounts.ResetMfa(ctx, id))
	next, err = authmethods.NewClient(tc.Client()).Authenticate(ctx, methodId, "login", login)
	require.NoError(t, err)
	assert.NotContains(t, next.Attributes, "mfa_required")

	audit, err := os.ReadFile(eventConfig.AuditEvents.Name())
	require.NoError(t, err)
	require.Contains(t, string(audit), "remove-mfa")
	for _, secretValue := range []string{"wrong-password", enrolment.Secret, recovery[0], recovery[1]} {
		assert.NotContains(t, string(audit), secretValue)
	}
}
