// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/auth/ldap"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/scim/scimstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/paktek123/hadd/internal/cmd/config"
)

func TestScim_Served(t *testing.T) {
	ctx := context.Background()
	conf, err := config.DevController()
	require.NoError(t, err)
	conf.Controller.ScimPublicUrl = "https://hadd.example.com"
	events := event.TestEventerConfig(t, "TestScim_Served", event.TestWithAuditSink(t), event.TestWithObservationSink(t))
	tc := controller.NewTestController(t, &controller.TestControllerOpts{
		Config:         conf,
		EnableEventing: true,
		EventerConfig:  &events.EventerConfig,
	})

	const orgId = "o_1234567890"
	wrapper, err := tc.Kms().GetWrapper(ctx, orgId, kms.KeyPurposeDatabase)
	require.NoError(t, err)
	am := ldap.TestAuthMethod(t, tc.DbConn(), wrapper, orgId, []string{"ldaps://ldap.example.com"})
	rw := db.New(tc.DbConn())
	store, err := scimstore.NewRepository(ctx, rw, rw)
	require.NoError(t, err)
	source, err := store.CreateSource(ctx, orgId, am.PublicId, "idp")
	require.NoError(t, err)
	_, token, err := store.CreateToken(ctx, source, time.Hour)
	require.NoError(t, err)

	base := tc.ApiAddrs()[0] + "/scim/v2/" + source
	do := func(method, path, token, body string) (int, string) {
		req, err := http.NewRequest(method, base+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(b)
	}

	code, _ := do("GET", "/Users", "hscim_wrong", "")
	assert.Equal(t, http.StatusUnauthorized, code)
	code, body := do("POST", "/Users", token, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"secretname"}`)
	require.Equal(t, http.StatusCreated, code, body)
	// The filter reaches the handler.
	code, body = do("GET", "/Users?filter="+url.QueryEscape(`userName eq "secretname"`), token, "")
	require.Equal(t, http.StatusOK, code, body)
	assert.Contains(t, body, `"totalResults":1`)
	code, body = do("GET", "/Users?filter="+url.QueryEscape(`userName eq "nobody"`), token, "")
	require.Equal(t, http.StatusOK, code, body)
	assert.Contains(t, body, `"totalResults":0`)

	b, err := os.ReadFile(events.AllEvents.Name())
	require.NoError(t, err)
	assert.Contains(t, string(b), "scim-change source="+source)
	for _, secret := range []string{strings.TrimPrefix(token, "hscim_"), "secretname", "nobody", "filter="} {
		assert.NotContains(t, string(b), secret)
	}
}

func TestScim_NotServedUnlessConfigured(t *testing.T) {
	tc := controller.NewTestController(t, nil)
	resp, err := http.Get(tc.ApiAddrs()[0] + "/scim/v2/scimsrc_1234567890/ServiceProviderConfig")
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.NotContains(t, resp.Header.Get("Content-Type"), "scim")
	assert.Empty(t, resp.Header.Get("WWW-Authenticate"))
	assert.NotEqual(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestScim_TokenIsNotReadAsAuthToken(t *testing.T) {
	req, err := http.NewRequest("GET", "http://localhost/scim/v2/x/Users", nil)
	require.NoError(t, err)
	// Underscores are part of the token's alphabet.
	req.Header.Set("Authorization", "Bearer hscim_abc_def")
	publicId, rest, _ := auth.GetTokenFromRequest(context.Background(), nil, req)
	assert.Empty(t, publicId)
	assert.Empty(t, rest)
}
