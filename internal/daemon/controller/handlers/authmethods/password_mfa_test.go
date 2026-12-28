// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authmethods_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	am "github.com/paktek123/hadd/internal/auth"
	"github.com/paktek123/hadd/internal/auth/ldap"
	"github.com/paktek123/hadd/internal/auth/mfa/mfastore"
	"github.com/paktek123/hadd/internal/auth/mfa/totp"
	"github.com/paktek123/hadd/internal/auth/oidc"
	"github.com/paktek123/hadd/internal/auth/password"
	"github.com/paktek123/hadd/internal/authtoken"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/authmethods"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestAuthenticate_PasswordMfa(t *testing.T) {
	ctx := context.Background()
	c := event.TestEventerConfig(t, "mfa-login", event.TestWithObservationSink(t))
	lock := &sync.Mutex{}
	require.NoError(t, event.InitSysEventer(hclog.New(&hclog.LoggerOptions{Mutex: lock, Name: "test"}), lock, "mfa-login", event.WithEventerConfig(&c.EventerConfig)))
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	o, _ := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))

	iamRepoFn := func() (*iam.Repository, error) { return iam.TestRepo(t, conn, wrapper), nil }
	oidcRepoFn := func() (*oidc.Repository, error) { return oidc.NewRepository(ctx, rw, rw, kmsCache) }
	ldapRepoFn := func() (*ldap.Repository, error) { return ldap.NewRepository(ctx, rw, rw, kmsCache) }
	pwRepoFn := func() (*password.Repository, error) { return password.NewRepository(ctx, rw, rw, kmsCache) }
	atRepoFn := func() (*authtoken.Repository, error) { return authtoken.NewRepository(ctx, rw, rw, kmsCache) }
	amRepoFn := func() (*am.AuthMethodRepository, error) { return am.NewAuthMethodRepository(ctx, rw, rw, kmsCache) }

	method := password.TestAuthMethods(t, conn, o.GetPublicId(), 1)[0]
	iam.TestSetPrimaryAuthMethod(t, iam.TestRepo(t, conn, wrapper), o, method.PublicId)
	pwRepo, err := pwRepoFn()
	require.NoError(t, err)
	acct, err := password.NewAccount(ctx, method.GetPublicId(), password.WithLoginName(testLoginName))
	require.NoError(t, err)
	acct, err = pwRepo.CreateAccount(ctx, o.GetPublicId(), acct, password.WithPassword(testPassword))
	require.NoError(t, err)

	s, err := authmethods.NewService(ctx, kmsCache, pwRepoFn, oidcRepoFn, iamRepoFn, atRepoFn, ldapRepoFn, amRepoFn, 1000)
	require.NoError(t, err)

	send := func(command string, a *pbs.PasswordLoginAttributes) (*pbs.AuthenticateResponse, error) {
		return s.Authenticate(auth.DisabledAuthTestContext(iamRepoFn, o.GetPublicId()), &pbs.AuthenticateRequest{
			AuthMethodId: method.GetPublicId(),
			Command:      command,
			Attrs:        &pbs.AuthenticateRequest_PasswordLoginAttributes{PasswordLoginAttributes: a},
		})
	}
	login := func() *pbs.AuthenticateResponse {
		resp, err := send("login", &pbs.PasswordLoginAttributes{LoginName: testLoginName, Password: testPassword})
		require.NoError(t, err)
		return resp
	}

	assert.NotEmpty(t, login().GetAuthTokenResponse().GetToken(), "no factor yet")

	factors, err := mfastore.NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	secret, err := factors.StartEnrolment(ctx, acct.GetPublicId())
	require.NoError(t, err)
	assert.NotEmpty(t, login().GetAuthTokenResponse().GetToken(), "unconfirmed factor")
	codeAt := func(offset time.Duration) string {
		c, err := totp.Code(secret, time.Now().Add(offset))
		require.NoError(t, err)
		return c
	}
	recovery, err := factors.Confirm(ctx, acct.GetPublicId(), codeAt(0))
	require.NoError(t, err)

	challenge := func() string {
		resp := login()
		assert.Nil(t, resp.GetAuthTokenResponse(), "a password alone gives no token")
		fields := resp.GetAttributes().GetFields()
		assert.True(t, fields["mfa_required"].GetBoolValue())
		assert.NotContains(t, fields, "token")
		return fields["challenge"].GetStringValue()
	}
	refused := func(a *pbs.PasswordLoginAttributes) {
		t.Helper()
		resp, err := send("mfa", a)
		assert.ErrorIs(t, err, handlers.ApiErrorWithCode(codes.Unauthenticated))
		assert.Nil(t, resp)
	}

	first := challenge()
	refused(&pbs.PasswordLoginAttributes{Challenge: first + "x", RecoveryCode: recovery[0]})
	resp, err := send("mfa", &pbs.PasswordLoginAttributes{Challenge: first, Code: codeAt(totp.Period)})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.GetAuthTokenResponse().GetToken())
	refused(&pbs.PasswordLoginAttributes{Challenge: first, RecoveryCode: recovery[0]})

	resp, err = send("mfa", &pbs.PasswordLoginAttributes{Challenge: challenge(), RecoveryCode: recovery[1]})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.GetAuthTokenResponse().GetToken())
	refused(&pbs.PasswordLoginAttributes{Challenge: challenge(), RecoveryCode: recovery[1]})

	for _, bad := range []*pbs.PasswordLoginAttributes{
		{Challenge: challenge()},
		{Challenge: challenge(), Code: "1", RecoveryCode: "2"},
		{Code: "123456"},
	} {
		_, err = send("mfa", bad)
		assert.ErrorIs(t, err, handlers.ApiErrorWithCode(codes.InvalidArgument))
	}

	// The count is per account: new challenges do not reset it.
	for range 5 {
		refused(&pbs.PasswordLoginAttributes{Challenge: challenge(), Code: "abcdef"})
	}
	refused(&pbs.PasswordLoginAttributes{Challenge: challenge(), RecoveryCode: recovery[2]})
}
