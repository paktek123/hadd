// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ldap

import (
	"context"
	"fmt"
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/jimlambrt/gldap/testdirectory"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A directory user that SCIM did not provision is refused, and gets no account.
func TestRepository_Authenticate_requireProvisionedUsers(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	root := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, root)
	r, err := NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	org, _ := iam.TestScopes(t, iam.TestRepo(t, conn, root))
	wrapper, err := kmsCache.GetWrapper(ctx, org.PublicId, kms.KeyPurposeDatabase)
	require.NoError(t, err)

	td := testdirectory.Start(t,
		testdirectory.WithDefaults(t, &testdirectory.Defaults{AllowAnonymousBind: true}),
		testdirectory.WithLogger(t, hclog.New(&hclog.LoggerOptions{Level: hclog.Error})),
	)
	td.SetUsers(testdirectory.NewUsers(t, []string{"alice"})...)
	certs, err := ParseCertificates(ctx, td.Cert())
	require.NoError(t, err)
	am := TestAuthMethod(t, conn, wrapper, org.PublicId, []string{fmt.Sprintf("ldaps://%s:%d", td.Host(), td.Port())},
		WithCertificates(ctx, certs...), WithDiscoverDn(ctx), WithUserDn(ctx, testdirectory.DefaultUserDN))

	_, err = rw.Exec(ctx, `insert into scim_source (public_id, scope_id, auth_method_id, name) values ('scims_1234567890', ?, ?, 'idp')`,
		[]any{org.PublicId, am.PublicId})
	require.NoError(t, err)

	_, err = r.Authenticate(ctx, am.PublicId, "alice", "password")
	assert.Truef(t, errors.Match(errors.T(errors.Forbidden), err), "%v", err)
	// A wrong password is not told that the user is not provisioned.
	_, err = r.Authenticate(ctx, am.PublicId, "alice", "wrong")
	require.Error(t, err)
	assert.False(t, errors.Match(errors.T(errors.Forbidden), err))
	accts, _, err := r.queryAccounts(ctx, "auth_method_id = ?", []any{am.PublicId})
	require.NoError(t, err)
	assert.Empty(t, accts)
}
