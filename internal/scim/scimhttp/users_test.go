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
	"github.com/paktek123/hadd/internal/auth/oidc"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/scim/scimstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandler_Users(t *testing.T) {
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
	ldapRepo, err := ldap.NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	oidcRepo, err := oidc.NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	accounts := Accounts{LDAP: ldapRepo, OIDC: oidcRepo}
	store, err := scimstore.NewRepository(ctx, rw, rw)
	require.NoError(t, err)

	newSource := func(name, authMethodId string) (string, string) {
		id, err := store.CreateSource(ctx, org.PublicId, authMethodId, name)
		require.NoError(t, err)
		_, token, err := store.CreateToken(ctx, id, time.Hour)
		require.NoError(t, err)
		return id, token
	}
	source, token := newSource("idp", am.PublicId)
	other, otherToken := newSource("other", am.PublicId)

	h, err := New(ctx, store, iamRepo, "https://hadd.example.com", WithUsers(accounts))
	require.NoError(t, err)
	serve := func(h http.Handler, method, src, tok, path, body string) (int, map[string]any) {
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
	do := func(method, path, body string) (int, map[string]any) {
		return serve(h, method, source, token, path, body)
	}
	user := func(userName, rest string) string {
		return fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":%q%s}`, userName, rest)
	}
	patch := func(ops string) string {
		return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + ops + `]}`
	}
	accountCount := func() int {
		rows, err := rw.Query(ctx, `select count(*) from auth_account where auth_method_id = ?`, []any{am.PublicId})
		require.NoError(t, err)
		defer rows.Close()
		require.True(t, rows.Next())
		var n int
		require.NoError(t, rows.Scan(&n))
		return n
	}
	active := func(path string) any {
		code, got := do("GET", path, "")
		require.Equal(t, http.StatusOK, code, got)
		return got["active"]
	}

	// Users are served only when configured.
	bare, err := New(ctx, store, iamRepo, "https://hadd.example.com")
	require.NoError(t, err)
	code, _ := serve(bare, "POST", source, token, "/Users", user("alice", ""))
	assert.Equal(t, http.StatusNotFound, code)
	code, _ = serve(h, "POST", source, otherToken, "/Users", user("alice", ""))
	assert.Equal(t, http.StatusUnauthorized, code)
	assert.Zero(t, accountCount())

	code, got := do("POST", "/Users", user("Alice", `,"displayName":"Alice A","externalId":"e1","emails":[{"value":"alice@example.com"}]`))
	require.Equal(t, http.StatusCreated, code, got)
	id := got["id"].(string)
	path := "/Users/" + id
	assert.Equal(t, "Alice", got["userName"])
	assert.Equal(t, "Alice A", got["displayName"])
	assert.Equal(t, true, got["active"])
	assert.Len(t, got["emails"], 1)
	accountIds, err := iamRepo.ListUserAccounts(ctx, id)
	require.NoError(t, err)
	assert.Len(t, accountIds, 1)

	// The hadd user is named after the userName, so display names can repeat.
	hadd, _, err := iamRepo.LookupUser(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "Alice", hadd.Name)
	code, got = do("POST", "/Users", user("alice2", `,"displayName":"Alice A"`))
	require.Equal(t, http.StatusCreated, code, got)
	assert.Equal(t, "Alice A", got["displayName"])

	code, got = do("GET", "/Users?filter="+url.QueryEscape(`userName eq "alice"`), "")
	require.Equal(t, http.StatusOK, code, got)
	assert.EqualValues(t, 1, got["totalResults"])

	// Nothing existing is adopted, and a refused create leaves nothing behind.
	before := accountCount()
	ldap.TestAccount(t, conn, am, "carol")
	local := iam.TestUser(t, iamRepo, org.PublicId, iam.WithName("Local Admin")).PublicId
	for name, body := range map[string]string{
		"linked userName":   user("ALICE", ""),
		"linked externalId": user("bob", `,"externalId":"e1"`),
		"existing account":  user("carol", ""),
		"userName taken":    user("Local Admin", ""),
	} {
		code, got = do("POST", "/Users", body)
		assert.Equal(t, http.StatusConflict, code, "%s: %v", name, got)
	}
	assert.Equal(t, before+1, accountCount(), "only carol's")

	for _, method := range []string{"GET", "PUT", "PATCH", "DELETE"} {
		code, _ = serve(h, method, other, otherToken, path, "{}")
		assert.Equal(t, http.StatusNotFound, code, method)
		code, _ = do(method, "/Users/"+local, "{}")
		assert.Equal(t, http.StatusNotFound, code, method)
	}

	deactivate := `{"op":"replace","path":"active","value":"False"}`
	code, got = do("PATCH", path, patch(deactivate))
	require.Equal(t, http.StatusOK, code, got)
	assert.Equal(t, false, got["active"])

	// A replace that leaves out active does not reactivate.
	code, got = do("PUT", path, user("alice", `,"displayName":"Alice B"`))
	require.Equal(t, http.StatusOK, code, got)
	assert.Equal(t, "Alice B", got["displayName"])
	hadd, _, err = iamRepo.LookupUser(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "Alice", hadd.Name, "a new display name does not rename the user")
	assert.Equal(t, false, got["active"])
	assert.Equal(t, "e1", got["externalId"])

	// A refused request does not reactivate either.
	code, _ = do("PUT", path, user("alicia", `,"active":true`))
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Equal(t, false, active(path))
	code, got = do("PUT", path, user("alice", `,"active":true`))
	require.Equal(t, http.StatusOK, code, got)
	assert.Equal(t, true, got["active"])

	// Deactivation is kept although the rest of the request is refused.
	code, _ = do("PATCH", path, patch(deactivate+`,{"op":"replace","path":"userName","value":"alicia"}`))
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Equal(t, false, active(path))

	code, got = do("PATCH", path, patch(`{"op":"replace","path":"externalId","value":"e2"}`))
	require.Equal(t, http.StatusOK, code, got)
	assert.Equal(t, "e2", got["externalId"])

	code, _ = do("DELETE", path, "")
	assert.Equal(t, http.StatusNoContent, code)
	code, _ = do("GET", path, "")
	assert.Equal(t, http.StatusNotFound, code)
	deactivated, err := store.Deactivated(ctx, id)
	require.NoError(t, err)
	assert.True(t, deactivated)
	code, _ = do("POST", "/Users", user("alice", ""))
	assert.Equal(t, http.StatusConflict, code, "cannot be recreated to reactivate")

	code, got = do("POST", "/Users", user("dave", `,"active":false`))
	require.Equal(t, http.StatusCreated, code, got)
	assert.Equal(t, false, got["active"])

	// An OIDC source creates an account with the userName as subject.
	oidcMethod := oidc.TestAuthMethod(t, conn, wrapper, org.PublicId, oidc.ActivePrivateState, "client", "secret",
		oidc.WithIssuer(oidc.TestConvertToUrls(t, "https://idp.example.com")[0]),
		oidc.WithApiUrl(oidc.TestConvertToUrls(t, "https://hadd.example.com")[0]),
		oidc.WithSigningAlgs(oidc.RS256))
	oidcSource, oidcTok := newSource("oidc", oidcMethod.PublicId)
	code, got = serve(h, "POST", oidcSource, oidcTok, "/Users", user("sub-1", `,"emails":[{"value":"s@example.com"}]`))
	require.Equal(t, http.StatusCreated, code, got)
	assert.Equal(t, "sub-1", got["userName"])
	assert.Equal(t, "sub-1", got["displayName"])
	code, got = serve(h, "PATCH", oidcSource, oidcTok, "/Users/"+got["id"].(string), patch(`{"op":"replace","path":"displayName","value":"Sub One"}`))
	require.Equal(t, http.StatusOK, code, got)
	assert.Equal(t, "Sub One", got["displayName"])
	assert.Len(t, got["emails"], 1)
}
