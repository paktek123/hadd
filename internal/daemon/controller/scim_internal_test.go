// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
)

func TestSetupScim_url(t *testing.T) {
	for _, bad := range []string{
		"http://hadd.example.com", "hadd.example.com", "https://", "https://hadd.example.com/api",
		"https://user@hadd.example.com", "https://hadd.example.com?x=1", "https://hadd.example.com#x",
	} {
		c := &Controller{conf: &Config{RawConfig: &config.Config{Controller: &config.Controller{ScimPublicUrl: bad}}}}
		err := setupScim(context.Background(), c, &db.Db{})
		assert.Error(t, err, bad)
		assert.Nil(t, c.scimHandler, bad)
	}
}

// SCIM requests are limited before their token is looked up.
func TestLimitScim(t *testing.T) {
	l, err := newScimLimiter()
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Shutdown() })
	served := 0
	h := limitScim(context.Background(), l, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served++ }))
	do := func(ip string) *httptest.ResponseRecorder {
		ctx, err := event.NewRequestInfoContext(context.Background(), &event.RequestInfo{Id: "i", EventId: "e", ClientIp: ip})
		require.NoError(t, err)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/scim/v2/x/Users", nil).WithContext(ctx))
		return w
	}
	for range scimIpRequestLimit {
		require.Equal(t, http.StatusOK, do("192.0.2.1").Code)
	}
	w := do("192.0.2.1")
	assert.Equal(t, http.StatusTooManyRequests, w.Code)
	assert.NotEmpty(t, w.Header().Get("Retry-After"))
	assert.Equal(t, scimIpRequestLimit, served)
	assert.Equal(t, http.StatusOK, do("192.0.2.2").Code)

	// Without a client address a request cannot be limited, so it is refused.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/scim/v2/x/Users", nil))
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}
