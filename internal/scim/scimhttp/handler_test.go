// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func TestHandler_Groups(t *testing.T) {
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

	newSource := func(name string) (string, string) {
		id, err := store.CreateSource(ctx, org.PublicId, am.PublicId, name)
		require.NoError(t, err)
		_, token, err := store.CreateToken(ctx, id, time.Hour)
		require.NoError(t, err)
		return id, token
	}
	source, token := newSource("idp")
	other, otherToken := newSource("other")

	account := ldap.TestAccount(t, conn, am, "alice")
	alice := iam.TestUser(t, iamRepo, org.PublicId, iam.WithAccountIds(account.PublicId)).PublicId
	require.NoError(t, store.LinkUser(ctx, source, scimstore.UserLink{UserId: alice, AccountId: account.PublicId, UserName: "alice"}))
	local := iam.TestUser(t, iamRepo, org.PublicId).PublicId
	existing := iam.TestGroup(t, conn, org.PublicId, iam.WithName("admins"))

	h, err := New(ctx, store, iamRepo, "https://hadd.example.com")
	require.NoError(t, err)
	do := func(method, src, tok, path, body string) (int, map[string]any) {
		req := httptest.NewRequest(method, "/scim/v2/"+src+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		out := map[string]any{}
		if w.Body.Len() > 0 {
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out), w.Body.String())
		}
		return w.Code, out
	}
	group := func(name string, members ...string) string {
		var m []string
		for _, id := range members {
			m = append(m, fmt.Sprintf(`{"value":%q}`, id))
		}
		return fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":%q,"externalId":"x-%s","members":[%s]}`, name, name, strings.Join(m, ","))
	}
	patch := func(ops string) string {
		return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + ops + `]}`
	}

	code, _ := do("GET", source, otherToken, "/Groups", "")
	assert.Equal(t, http.StatusUnauthorized, code, "another source's token")
	code, _ = do("GET", "scim_nothing", token, "/Groups", "")
	assert.Equal(t, http.StatusUnauthorized, code)
	code, _ = do("GET", source, token, "/ServiceProviderConfig", "")
	assert.Equal(t, http.StatusOK, code)

	code, _ = do("POST", source, token, "/Groups", group("ops", local))
	assert.Equal(t, http.StatusBadRequest, code, "unmanaged member")
	code, _ = do("POST", source, token, "/Groups", group("admins"))
	assert.Equal(t, http.StatusConflict, code, "an existing group is not adopted")

	code, got := do("POST", source, token, "/Groups", group("ops", alice))
	require.Equal(t, http.StatusCreated, code, got)
	id := got["id"].(string)
	assert.Len(t, got["members"], 1)

	code, got = do("GET", source, token, "/Groups?filter="+url.QueryEscape(`displayName eq "ops"`), "")
	assert.Equal(t, http.StatusOK, code)
	assert.EqualValues(t, 1, got["totalResults"])
	code, _ = do("GET", source, token, "/Groups?filter="+url.QueryEscape(`id pr`), "")
	assert.Equal(t, http.StatusBadRequest, code)

	for _, method := range []string{"GET", "PATCH", "DELETE"} {
		code, _ = do(method, other, otherToken, "/Groups/"+id, "")
		assert.Equal(t, http.StatusNotFound, code, method)
		code, _ = do(method, source, token, "/Groups/"+existing.PublicId, "")
		assert.Equal(t, http.StatusNotFound, code, method)
	}

	rename := `{"op":"replace","path":"displayName","value":"sre"}`
	remove := `{"op":"remove","path":"members"}`
	taken := `{"op":"replace","path":"displayName","value":"admins"}`
	code, _ = do("PATCH", source, token, "/Groups/"+id, patch(remove+","+taken))
	assert.Equal(t, http.StatusConflict, code, "name in use")
	code, got = do("PATCH", source, token, "/Groups/"+id, patch(rename))
	require.Equal(t, http.StatusOK, code, got)
	assert.Equal(t, "sre", got["displayName"])
	assert.Len(t, got["members"], 1, "the refused patch changed nothing")

	both := func(name, members string) string {
		return patch(fmt.Sprintf(`{"op":"replace","path":"members","value":[%s]},{"op":"replace","path":"displayName","value":%q}`, members, name))
	}
	code, got = do("PATCH", source, token, "/Groups/"+id, both("empty", ""))
	require.Equal(t, http.StatusOK, code, got)
	assert.Equal(t, "empty", got["displayName"])
	assert.Empty(t, got["members"])
	code, got = do("PATCH", source, token, "/Groups/"+id, both("sre", fmt.Sprintf(`{"value":%q}`, alice)))
	require.Equal(t, http.StatusOK, code, got)
	assert.Equal(t, "sre", got["displayName"])
	assert.Len(t, got["members"], 1)

	iam.TestGroupMember(t, conn, id, local)
	code, got = do("GET", source, token, "/Groups/"+id, "")
	assert.Equal(t, http.StatusOK, code)
	assert.Len(t, got["members"], 1, "only managed members are shown")
	code, _ = do("DELETE", source, token, "/Groups/"+id, "")
	assert.Equal(t, http.StatusConflict, code, "has a local member")
	_, err = rw.Exec(ctx, `delete from iam_group_member_user where group_id = ? and member_id = ?`, []any{id, local})
	require.NoError(t, err)

	role := iam.TestRole(t, conn, org.PublicId)
	iam.TestGroupRole(t, conn, role.PublicId, id)
	code, _ = do("DELETE", source, token, "/Groups/"+id, "")
	assert.Equal(t, http.StatusConflict, code, "assigned to a role")
	_, err = rw.Exec(ctx, `delete from iam_group_role where principal_id = ?`, []any{id})
	require.NoError(t, err)
	code, _ = do("DELETE", source, token, "/Groups/"+id, "")
	assert.Equal(t, http.StatusNoContent, code)
	code, _ = do("GET", source, token, "/Groups/"+id, "")
	assert.Equal(t, http.StatusNotFound, code)
}
