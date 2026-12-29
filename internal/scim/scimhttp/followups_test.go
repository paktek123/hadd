// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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

func TestHandler_Followups(t *testing.T) {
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

	doContext := func(ctx context.Context, method, path, body string) (int, map[string]any) {
		req := httptest.NewRequest(method, "/scim/v2/"+source+path, strings.NewReader(body)).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		out := map[string]any{}
		if w.Body.Len() > 0 {
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out), w.Body.String())
		}
		return w.Code, out
	}
	do := func(method, path, body string) (int, map[string]any) {
		return doContext(ctx, method, path, body)
	}
	user := func(userName, rest string) string {
		return fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":%q%s}`, userName, rest)
	}
	group := func(name, member string) string {
		return fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":%q,"members":[{"value":%q}]}`, name, member)
	}
	create := func(path, body string) string {
		code, got := do("POST", path, body)
		require.Equal(t, http.StatusCreated, code, got)
		return got["id"].(string)
	}
	count := func(query string, args ...any) int {
		rows, err := rw.Query(ctx, query, args)
		require.NoError(t, err)
		defer rows.Close()
		require.True(t, rows.Next())
		var n int
		require.NoError(t, rows.Scan(&n))
		return n
	}
	exec := func(query string) {
		_, err := rw.Exec(ctx, query, nil)
		require.NoError(t, err)
	}

	t.Run("a deleted user does not block its groups", func(t *testing.T) {
		alice := create("/Users", user("alice", ""))
		ops := create("/Groups", group("ops", alice))
		local := iam.TestGroup(t, conn, org.PublicId)
		iam.TestGroupMember(t, conn, local.PublicId, alice)
		before, _, err := iamRepo.LookupGroup(ctx, ops)
		require.NoError(t, err)

		code, _ := do("DELETE", "/Users/"+alice, "")
		require.Equal(t, http.StatusNoContent, code)
		after, members, err := iamRepo.LookupGroup(ctx, ops)
		require.NoError(t, err)
		assert.Empty(t, members)
		assert.Greater(t, after.Version, before.Version)
		_, members, err = iamRepo.LookupGroup(ctx, local.PublicId)
		require.NoError(t, err)
		assert.Len(t, members, 1, "a group the source does not manage is not changed")
		code, got := do("DELETE", "/Groups/"+ops, "")
		assert.Equal(t, http.StatusNoContent, code, got)
	})

	t.Run("an invalid request still deactivates", func(t *testing.T) {
		const patch = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[%s]}`
		for i, tt := range []struct{ method, body string }{
			{"PATCH", fmt.Sprintf(patch, `{"op":"replace","path":"active","value":false},{"op":"replace","path":"title","value":"x"}`)},
			{"PATCH", fmt.Sprintf(patch, `{"op":"remove","path":"externalId"},{"op":"Replace","value":{"Active":"False","nickName":"x"}}`)},
			{"PATCH", fmt.Sprintf(patch, `{"op":5},{"op":"add","path":"active","value":"false"}`)},
			{"PUT", user("", `,"active":false`)},
			{"PUT", user("x", `,"active":"False"`)},
		} {
			id := create("/Users", user(fmt.Sprintf("u%d", i), ""))
			code, got := do(tt.method, "/Users/"+id, tt.body)
			assert.Equal(t, http.StatusBadRequest, code, "%d: %v", i, got)
			deactivated, err := store.Deactivated(ctx, id)
			require.NoError(t, err)
			assert.True(t, deactivated, "%d", i)
		}
		id := create("/Users", user("stays", ""))
		code, _ := do("PATCH", "/Users/"+id, fmt.Sprintf(patch, `{"op":"remove","path":"active"},{"op":"replace","path":"active","value":true},{"op":"replace","path":"title","value":"x"}`))
		assert.Equal(t, http.StatusBadRequest, code)
		deactivated, err := store.Deactivated(ctx, id)
		require.NoError(t, err)
		assert.False(t, deactivated)
	})

	t.Run("a cancelled create leaves nothing behind", func(t *testing.T) {
		exec(`create function test_slow() returns trigger as $$ begin perform pg_sleep(3); return new; end; $$ language plpgsql`)
		exec(`create trigger test_slow before insert on scim_user_link for each row execute function test_slow()`)
		defer exec(`drop trigger test_slow on scim_user_link`)

		reqCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			// Cancel once the user exists and its link is being stored.
			for range 200 {
				rows, err := rw.Query(ctx, `select 1 from iam_user where name = 'gone'`, nil)
				if err != nil {
					break
				}
				found := rows.Next()
				_ = rows.Close()
				if found {
					cancel()
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
		}()
		code, got := doContext(reqCtx, "POST", "/Users", user("gone", ""))
		require.ErrorIs(t, reqCtx.Err(), context.Canceled)
		assert.NotEqual(t, http.StatusCreated, code, got)
		assert.Zero(t, count(`select count(*) from iam_user where name = 'gone'`))
		assert.Zero(t, count(`select count(*) from auth_ldap_account where login_name = 'gone'`))
	})

	t.Run("a rename that changes nothing is reported", func(t *testing.T) {
		id := create("/Users", user("renamed", ""))
		g := create("/Groups", group("team", id))
		exec(`create function test_skip() returns trigger as $$ begin return null; end; $$ language plpgsql`)
		exec(`create trigger test_skip before update on iam_group for each row execute function test_skip()`)
		exec(`create trigger test_skip before update on auth_ldap_account for each row execute function test_skip()`)
		defer exec(`drop function test_skip() cascade`)

		const patch = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"new"}]}`
		for _, path := range []string{"/Users/" + id, "/Groups/" + g} {
			code, got := do("PATCH", path, patch)
			assert.Equal(t, http.StatusConflict, code, "%s: %v", path, got)
		}
	})
}
