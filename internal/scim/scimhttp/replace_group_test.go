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
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/scim/scimstore"
	"github.com/paktek123/hadd/internal/types/resource"
	"github.com/paktek123/hadd/internal/types/scope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandler_ReplaceGroup(t *testing.T) {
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

	newUser := func(name string) string {
		account := ldap.TestAccount(t, conn, am, name)
		id := iam.TestUser(t, iamRepo, org.PublicId, iam.WithAccountIds(account.PublicId)).PublicId
		require.NoError(t, store.LinkUser(ctx, source, scimstore.UserLink{UserId: id, AccountId: account.PublicId, UserName: name}))
		return id
	}
	alice, bob := newUser("alice"), newUser("bob")
	local := iam.TestUser(t, iamRepo, org.PublicId).PublicId

	h, err := New(ctx, store, iamRepo, "https://hadd.example.com")
	require.NoError(t, err)
	do := func(method, path, body string) (int, map[string]any) {
		req := httptest.NewRequest(method, "/scim/v2/"+source+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		out := map[string]any{}
		if w.Body.Len() > 0 {
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out), w.Body.String())
		}
		return w.Code, out
	}
	group := func(name, externalId string, members ...string) string {
		var m []string
		for _, id := range members {
			m = append(m, fmt.Sprintf(`{"value":%q}`, id))
		}
		return fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":%q,"externalId":%q,"members":[%s]}`, name, externalId, strings.Join(m, ","))
	}
	memberIds := func(groupId string) []string {
		members, err := iamRepo.ListGroupMembers(ctx, groupId)
		require.NoError(t, err)
		var ids []string
		for _, m := range members {
			ids = append(ids, m.MemberId)
		}
		return ids
	}

	code, got := do("POST", "/Groups", group("ops", "x1", alice))
	require.Equal(t, http.StatusCreated, code, got)
	id := got["id"].(string)
	path := "/Groups/" + id

	// An administrator gives the group a role: membership decides who has its
	// grants.
	role := iam.TestRole(t, conn, org.PublicId)
	iam.TestRoleGrant(t, conn, role.PublicId, "ids=*;type=group;actions=read")
	iam.TestGroupRole(t, conn, role.PublicId, id)
	granted := func(userId string) bool {
		grants, err := iamRepo.GrantsForUser(ctx, userId, []resource.Type{resource.Group}, scope.Global.String(), iam.WithRecursive(true))
		require.NoError(t, err)
		for _, g := range grants {
			if g.RoleId == role.PublicId {
				return true
			}
		}
		return false
	}
	require.True(t, granted(alice))
	require.False(t, granted(bob))

	code, got = do("PUT", path, group("ops", "x1", bob))
	require.Equal(t, http.StatusOK, code, got)
	assert.Equal(t, []string{bob}, memberIds(id))
	assert.False(t, granted(alice))
	assert.True(t, granted(bob))

	// A member someone else added is not removed.
	iam.TestGroupMember(t, conn, id, local)
	code, got = do("PUT", path, group("ops", ""))
	require.Equal(t, http.StatusOK, code, got)
	assert.Equal(t, []string{local}, memberIds(id))
	assert.Equal(t, "x1", got["externalId"], "an omitted externalId is kept")
	assert.False(t, granted(bob))

	// Nor can the source add a user it does not manage.
	_, err = rw.Exec(ctx, `delete from iam_group_member_user where group_id = ? and member_id = ?`, []any{id, local})
	require.NoError(t, err)
	code, _ = do("PUT", path, group("ops", "x1", local))
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Empty(t, memberIds(id))

	code, got = do("PUT", path, group("sre", "x9", alice))
	assert.Equal(t, http.StatusBadRequest, code, got)
	code, got = do("GET", path, "")
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, "ops", got["displayName"], "a refused replace changes nothing")
	assert.Empty(t, memberIds(id))

	code, got = do("PUT", path, group("sre", "x1"))
	require.Equal(t, http.StatusOK, code, got)
	assert.Equal(t, "sre", got["displayName"])

	code, got = do("PUT", path, group("web", "x1", alice))
	require.Equal(t, http.StatusOK, code, got)
	assert.Equal(t, "web", got["displayName"])
	assert.Equal(t, []string{alice}, memberIds(id))
	code, got = do("PUT", path, group("sre", "x1"))
	require.Equal(t, http.StatusOK, code, got)
	assert.Empty(t, memberIds(id))

	code, got = do("PUT", path, group("sre", "x2"))
	require.Equal(t, http.StatusOK, code, got)
	assert.Equal(t, "x2", got["externalId"])

	code, _ = do("POST", "/Groups", group("dev", "x3"))
	require.Equal(t, http.StatusCreated, code)
	code, _ = do("PUT", path, group("dev", "x2"))
	assert.Equal(t, http.StatusConflict, code, "name in use")
	code, _ = do("PUT", path, group("dev", "x2", alice))
	assert.Equal(t, http.StatusConflict, code, "name in use, with a member change")
	assert.Empty(t, memberIds(id), "nothing is applied")
	code, _ = do("PUT", path, group("sre", "x3"))
	assert.Equal(t, http.StatusConflict, code, "externalId in use")

	existing := iam.TestGroup(t, conn, org.PublicId, iam.WithName("admins"))
	code, _ = do("PUT", "/Groups/"+existing.PublicId, group("admins", "", alice))
	assert.Equal(t, http.StatusNotFound, code)
	assert.Empty(t, memberIds(existing.PublicId))
}
