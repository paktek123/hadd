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

const (
	userURN  = "urn:ietf:params:scim:schemas:core:2.0:User"
	groupURN = "urn:ietf:params:scim:schemas:core:2.0:Group"
	errorURN = "urn:ietf:params:scim:api:messages:2.0:Error"
	listURN  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
)

// TestConformance checks the endpoint against what RFC 7643 and RFC 7644 ask
// of a service provider, in the manner of a SCIM compliance suite. Where hadd
// deliberately does less than the RFC, docs/scim.md says so.
func TestConformance(t *testing.T) {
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
	store, err := scimstore.NewRepository(ctx, rw, rw)
	require.NoError(t, err)
	source, err := store.CreateSource(ctx, org.PublicId, am.PublicId, "idp")
	require.NoError(t, err)
	_, token, err := store.CreateToken(ctx, source, time.Hour)
	require.NoError(t, err)
	h, err := New(ctx, store, iamRepo, "https://hadd.example.com", WithUsers(Accounts{LDAP: ldapRepo, OIDC: oidcRepo}))
	require.NoError(t, err)
	base := "https://hadd.example.com/scim/v2/" + source

	// do sends a request and checks what holds for every answer.
	do := func(t *testing.T, method, path, body string) (*httptest.ResponseRecorder, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(method, "/scim/v2/"+source+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/scim+json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		out := map[string]any{}
		if w.Body.Len() == 0 {
			return w, out
		}
		assert.Equal(t, "application/scim+json", w.Header().Get("Content-Type"), "%s %s", method, path)
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out), w.Body.String())
		require.NotEmpty(t, out["schemas"], w.Body.String())
		if w.Code >= 400 {
			assert.Equal(t, []any{errorURN}, out["schemas"])
			assert.Equal(t, fmt.Sprint(w.Code), out["status"], "status is a string")
		}
		return w, out
	}
	wantError := func(t *testing.T, method, path, body string, status int, scimType string) {
		t.Helper()
		w, got := do(t, method, path, body)
		assert.Equal(t, status, w.Code, "%s %s %s: %v", method, path, body, got)
		if scimType != "" {
			assert.Equal(t, scimType, got["scimType"], "%s %s %s", method, path, body)
		}
	}
	list := func(t *testing.T, path string) (map[string]any, []any) {
		t.Helper()
		w, got := do(t, "GET", path, "")
		require.Equal(t, http.StatusOK, w.Code, got)
		assert.Equal(t, []any{listURN}, got["schemas"])
		resources, ok := got["Resources"].([]any)
		require.True(t, ok, got)
		assert.EqualValues(t, len(resources), got["itemsPerPage"])
		assert.Contains(t, got, "totalResults")
		assert.Contains(t, got, "startIndex")
		return got, resources
	}
	created := func(t *testing.T, path, body, resourceType string) map[string]any {
		t.Helper()
		w, got := do(t, "POST", path, body)
		require.Equal(t, http.StatusCreated, w.Code, got)
		id, _ := got["id"].(string)
		require.NotEmpty(t, id)
		meta := got["meta"].(map[string]any)
		assert.Equal(t, resourceType, meta["resourceType"])
		assert.Equal(t, base+path+"/"+id, meta["location"])
		assert.Equal(t, meta["location"], w.Header().Get("Location"))
		for _, stamp := range []string{"created", "lastModified"} {
			s, _ := meta[stamp].(string)
			_, err := time.Parse(time.RFC3339, s)
			assert.NoError(t, err, stamp)
		}
		return got
	}
	patch := func(ops string) string {
		return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + ops + `]}`
	}
	user := func(name, rest string) string {
		return fmt.Sprintf(`{"schemas":[%q],"userName":%q%s}`, userURN, name, rest)
	}
	group := func(name, rest string) string {
		return fmt.Sprintf(`{"schemas":[%q],"displayName":%q%s}`, groupURN, name, rest)
	}
	eq := func(attribute, value string) string {
		return url.QueryEscape(fmt.Sprintf("%s eq %q", attribute, value))
	}

	t.Run("discovery", func(t *testing.T) {
		w, got := do(t, "GET", "/ServiceProviderConfig", "")
		require.Equal(t, http.StatusOK, w.Code)
		for _, k := range []string{"patch", "bulk", "filter", "changePassword", "sort", "etag", "authenticationSchemes"} {
			assert.Contains(t, got, k)
		}
		for path, ids := range map[string][]string{"/ResourceTypes": {"User", "Group"}, "/Schemas": {userURN, groupURN}} {
			_, resources := list(t, path)
			require.Len(t, resources, len(ids))
			for _, id := range ids {
				w, one := do(t, "GET", path+"/"+id, "")
				require.Equal(t, http.StatusOK, w.Code, one)
				assert.Equal(t, id, one["id"])
				assert.Contains(t, resources, any(one))
			}
			wantError(t, "GET", path+"/nope", "", http.StatusNotFound, "")
			wantError(t, "GET", path+"?filter="+eq("id", "x"), "", http.StatusForbidden, "")
			wantError(t, "GET", path+"/"+ids[0]+"?filter="+eq("id", "x"), "", http.StatusForbidden, "")
		}
	})

	t.Run("errors", func(t *testing.T) {
		wantError(t, "GET", "/Users/u_0000000000", "", http.StatusNotFound, "")
		wantError(t, "GET", "/Groups/g_0000000000", "", http.StatusNotFound, "")
		wantError(t, "GET", "/Nothing", "", http.StatusNotFound, "")
		for _, path := range []string{"/Users", "/Groups"} {
			wantError(t, "POST", path, `{"schemas":`, http.StatusBadRequest, "invalidSyntax")
			wantError(t, "POST", path, `{}`, http.StatusBadRequest, "invalidValue")
			wantError(t, "GET", path+"?filter="+url.QueryEscape(`userName co "a"`), "", http.StatusBadRequest, "invalidFilter")
			wantError(t, "GET", path+"?count=many", "", http.StatusBadRequest, "invalidValue")
		}
		req := httptest.NewRequest("GET", "/scim/v2/"+source+"/Users", nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.Equal(t, "Bearer", w.Header().Get("WWW-Authenticate"))
	})

	t.Run("users", func(t *testing.T) {
		got, resources := list(t, "/Users")
		assert.EqualValues(t, 0, got["totalResults"])
		assert.Empty(t, resources)

		alice := created(t, "/Users", user("Alice", `,"displayName":"Alice A","externalId":"ext-1","emails":[{"value":"alice@example.com","primary":true}],"unknown":1`), "User")
		assert.Equal(t, "Alice", alice["userName"])
		assert.NotContains(t, alice, "password")
		path := "/Users/" + alice["id"].(string)
		created(t, "/Users", user("bob", ""), "User")
		wantError(t, "POST", "/Users", user("ALICE", ""), http.StatusConflict, "uniqueness")

		w, read := do(t, "GET", path, "")
		require.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, alice, read)

		for _, filter := range []string{eq("userName", "aLiCe"), eq("USERNAME", "Alice"), eq(userURN+":userName", "Alice"), eq("externalId", "ext-1")} {
			got, resources := list(t, "/Users?filter="+filter)
			assert.EqualValues(t, 1, got["totalResults"], filter)
			assert.Len(t, resources, 1, filter)
		}
		got, _ = list(t, "/Users?filter="+eq("userName", "nobody"))
		assert.EqualValues(t, 0, got["totalResults"])

		got, resources = list(t, "/Users?startIndex=2&count=1")
		assert.EqualValues(t, 2, got["totalResults"])
		assert.EqualValues(t, 2, got["startIndex"])
		assert.Len(t, resources, 1)
		got, resources = list(t, "/Users?startIndex=0&count=0")
		assert.EqualValues(t, 2, got["totalResults"])
		assert.EqualValues(t, 1, got["startIndex"])
		assert.Empty(t, resources)
		_, resources = list(t, "/Users?count=-1")
		assert.Empty(t, resources)
		_, resources = list(t, "/Users?startIndex=9")
		assert.Empty(t, resources)

		// Partial representations, RFC 7644 section 3.9.
		w, got = do(t, "GET", path+"?attributes=userName,"+userURN+":externalId,emails.value", "")
		require.Equal(t, http.StatusOK, w.Code)
		assert.ElementsMatch(t, []string{"schemas", "id", "userName", "externalId", "emails"}, keys(got))
		assert.Equal(t, []any{map[string]any{"value": "alice@example.com"}}, got["emails"])
		w, got = do(t, "GET", path+"?excludedAttributes=emails,META,id,schemas", "")
		require.Equal(t, http.StatusOK, w.Code)
		assert.ElementsMatch(t, []string{"schemas", "id", "userName", "externalId", "displayName", "active"}, keys(got))
		_, resources = list(t, "/Users?attributes=userName")
		for _, r := range resources {
			assert.ElementsMatch(t, []string{"schemas", "id", "userName"}, keys(r.(map[string]any)))
		}

		w, got = do(t, "PUT", path, user("Alice", `,"id":"ignored","displayName":"Alice B"`))
		require.Equal(t, http.StatusOK, w.Code, got)
		assert.Equal(t, alice["id"], got["id"])
		assert.Equal(t, "Alice B", got["displayName"])
		wantError(t, "PUT", path, user("mallory", ""), http.StatusBadRequest, "mutability")

		for _, op := range []string{
			`{"op":"replace","path":"active","value":false}`,
			`{"op":"Replace","value":{"active":true}}`,
			`{"op":"add","path":"` + userURN + `:displayName","value":"Alice C"}`,
			`{"op":"replace","value":{"` + userURN + `:externalId":"ext-2"}}`,
		} {
			w, got = do(t, "PATCH", path, patch(op))
			require.Equal(t, http.StatusOK, w.Code, "%s: %v", op, got)
		}
		assert.Equal(t, true, got["active"])
		assert.Equal(t, "Alice C", got["displayName"])
		assert.Equal(t, "ext-2", got["externalId"])
		wantError(t, "PATCH", path, `{`, http.StatusBadRequest, "invalidSyntax")
		wantError(t, "PATCH", path, patch(`{"op":"remove"}`), http.StatusBadRequest, "noTarget")
		wantError(t, "PATCH", path, patch(`{"op":"replace","path":"title","value":"x"}`), http.StatusBadRequest, "invalidPath")

		w, _ = do(t, "DELETE", path, "")
		assert.Equal(t, http.StatusNoContent, w.Code)
		assert.Zero(t, w.Body.Len())
		wantError(t, "GET", path, "", http.StatusNotFound, "")
		wantError(t, "DELETE", path, "", http.StatusNotFound, "")
		got, _ = list(t, "/Users?filter="+eq("userName", "Alice"))
		assert.EqualValues(t, 0, got["totalResults"])
	})

	t.Run("groups", func(t *testing.T) {
		carol := created(t, "/Users", user("carol", ""), "User")["id"].(string)
		ops := created(t, "/Groups", group("Ops", `,"externalId":"g-1"`), "Group")
		assert.Equal(t, []any{}, ops["members"])
		path := "/Groups/" + ops["id"].(string)
		wantError(t, "POST", "/Groups", group("Ops", ""), http.StatusConflict, "uniqueness")

		for _, filter := range []string{eq("displayName", "OPS"), eq(groupURN+":displayName", "Ops"), eq("externalId", "g-1")} {
			got, _ := list(t, "/Groups?filter="+filter)
			assert.EqualValues(t, 1, got["totalResults"], filter)
		}
		_, resources := list(t, "/Groups?excludedAttributes=members")
		require.Len(t, resources, 1)
		assert.NotContains(t, resources[0], "members")

		members := func(got map[string]any) []any {
			out := []any{}
			ms, _ := got["members"].([]any)
			for _, m := range ms {
				assert.Equal(t, base+"/Users/"+m.(map[string]any)["value"].(string), m.(map[string]any)["$ref"])
				out = append(out, m.(map[string]any)["value"])
			}
			return out
		}
		send := func(op string) map[string]any {
			t.Helper()
			w, got := do(t, "PATCH", path, patch(op))
			require.Equal(t, http.StatusOK, w.Code, "%s: %v", op, got)
			return got
		}
		value := `[{"value":"` + carol + `"}]`
		assert.Equal(t, []any{carol}, members(send(`{"op":"add","path":"members","value":`+value+`}`)))
		assert.Empty(t, members(send(`{"op":"remove","path":"members[value eq \"`+carol+`\"]"}`)))
		assert.Equal(t, []any{carol}, members(send(`{"op":"add","value":{"members":`+value+`}}`)))
		assert.Empty(t, members(send(`{"op":"remove","path":"`+groupURN+`:members"}`)))
		assert.Equal(t, []any{carol}, members(send(`{"op":"Replace","value":{"members":`+value+`}}`)))
		// Okta renames a group without a path and repeats the id.
		got := send(`{"op":"replace","value":{"id":"` + ops["id"].(string) + `","displayName":"Operations"}}`)
		assert.Equal(t, "Operations", got["displayName"])
		assert.Equal(t, "Ops", send(`{"op":"add","path":"displayName","value":"Ops"}`)["displayName"])
		assert.Equal(t, "g-2", send(`{"op":"replace","path":"externalId","value":"g-2"}`)["externalId"])
		wantError(t, "PATCH", path, patch(`{"op":"replace","value":{"externalId":"g-3","displayName":"x"}}`), http.StatusBadRequest, "mutability")
		wantError(t, "PATCH", path, patch(`{"op":"remove"}`), http.StatusBadRequest, "noTarget")
		wantError(t, "PATCH", path, `{`, http.StatusBadRequest, "invalidSyntax")

		w, got := do(t, "PUT", path, group("Ops2", `,"members":[]`))
		require.Equal(t, http.StatusOK, w.Code, got)
		assert.Equal(t, "Ops2", got["displayName"])
		assert.Empty(t, members(got))

		w, _ = do(t, "DELETE", path, "")
		assert.Equal(t, http.StatusNoContent, w.Code)
		wantError(t, "GET", path, "", http.StatusNotFound, "")
	})
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
