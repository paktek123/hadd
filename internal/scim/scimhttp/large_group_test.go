// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimhttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/auth/ldap"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/scim/scimstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A member past the list limit must still be seen: a group with a local member
// beyond it is not deleted, and no managed member is left out when shown.
func TestHandler_LargeGroup(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	root := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, root)
	iamRepo := iam.TestRepo(t, conn, root)
	org, _ := iam.TestScopes(t, iamRepo)
	wrapper, err := kmsCache.GetWrapper(ctx, org.PublicId, kms.KeyPurposeDatabase)
	require.NoError(t, err)
	am := ldap.TestAuthMethod(t, conn, wrapper, org.PublicId, []string{"ldaps://ldap.example.com"})
	store, err := scimstore.NewRepository(ctx, rw, rw)
	require.NoError(t, err)
	source, err := store.CreateSource(ctx, org.PublicId, am.PublicId, "idp")
	require.NoError(t, err)
	_, token, err := store.CreateToken(ctx, source, time.Hour)
	require.NoError(t, err)
	group := iam.TestGroup(t, conn, org.PublicId)
	require.NoError(t, store.LinkGroup(ctx, source, group.PublicId, "g1"))

	const managed = db.DefaultLimit
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := rw.Exec(ctx, query, args)
		require.NoError(t, err)
	}
	exec(`insert into iam_user (public_id, scope_id)
select 'u_' || lpad(i::text, 10, '0'), ? from generate_series(1, ?) i`, org.PublicId, managed)
	exec(`insert into auth_ldap_account (public_id, auth_method_id, login_name)
select 'acctldap_' || lpad(i::text, 10, '0'), ?, 'user' || i from generate_series(1, ?) i`, am.PublicId, managed)
	exec(`update auth_account set iam_user_id = 'u_' || right(public_id, 10) where auth_method_id = ?`, am.PublicId)
	exec(`insert into scim_user_link (user_id, source_id, account_id, user_name)
select 'u_' || lpad(i::text, 10, '0'), ?, 'acctldap_' || lpad(i::text, 10, '0'), 'user' || i from generate_series(1, ?) i`, source, managed)
	exec(`insert into iam_group_member_user (group_id, member_id)
select ?, 'u_' || lpad(i::text, 10, '0') from generate_series(1, ?) i`, group.PublicId, managed)
	local := iam.TestUser(t, iamRepo, org.PublicId)
	iam.TestGroupMember(t, conn, group.PublicId, local.PublicId)

	h, err := New(ctx, store, iamRepo, "https://hadd.example.com")
	require.NoError(t, err)
	do := func(method string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/scim/v2/"+source+"/Groups/"+group.PublicId, strings.NewReader(""))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	assert.Equal(t, http.StatusConflict, do(http.MethodDelete).Code)
	require.NoError(t, store.ManagesGroup(ctx, source, group.PublicId), "the group is still there")

	// Now one more managed member than the limit, and no local one.
	exec(`delete from iam_group_member_user where member_id = ?`, local.PublicId)
	account := ldap.TestAccount(t, conn, am, "last")
	last := iam.TestUser(t, iamRepo, org.PublicId, iam.WithAccountIds(account.PublicId))
	require.NoError(t, store.LinkUser(ctx, source, scimstore.UserLink{UserId: last.PublicId, AccountId: account.PublicId, UserName: "last"}))
	iam.TestGroupMember(t, conn, group.PublicId, last.PublicId)
	got := do(http.MethodGet)
	assert.Equal(t, http.StatusOK, got.Code)
	assert.Equal(t, managed+1, strings.Count(got.Body.String(), `"value"`))
}
