// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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

// SCIM requests are limited before they are authenticated, and requests with
// an active token are limited apart from the rest.
func TestLimitScim(t *testing.T) {
	const token = "hscim_active"
	digest := sha256.Sum256([]byte(token))
	active := [][]byte{digest[:]}
	var listErr error
	s, err := newScimRateLimit(func(context.Context) ([][]byte, error) { return active, listErr }, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Shutdown() })
	now := time.Now()
	s.now = func() time.Time { return now }
	served := 0
	h := limitScim(context.Background(), s, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served++ }))
	do := func(ip, token string) *httptest.ResponseRecorder {
		ctx, err := event.NewRequestInfoContext(context.Background(), &event.RequestInfo{Id: "i", EventId: "e", ClientIp: ip})
		require.NoError(t, err)
		r := httptest.NewRequest("GET", "/scim/v2/x/Users", nil).WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// One address has its own limit.
	for range scimIpRequestLimit {
		require.Equal(t, http.StatusOK, do("192.0.2.1", "hscim_wrong").Code)
	}
	w := do("192.0.2.1", "hscim_wrong")
	assert.Equal(t, http.StatusTooManyRequests, w.Code)
	assert.NotEmpty(t, w.Header().Get("Retry-After"))
	assert.Equal(t, scimIpRequestLimit, served)

	// Use up the total from further addresses.
	for i := range scimTotalRequestLimit - scimIpRequestLimit {
		require.Equal(t, http.StatusOK, do(fmt.Sprintf("198.51.100.%d", i%10), "").Code)
	}
	assert.Equal(t, http.StatusTooManyRequests, do("192.0.2.2", "hscim_wrong").Code)
	// An active token is still served, also from a limited address.
	assert.Equal(t, http.StatusOK, do("192.0.2.1", token).Code)

	// A token has its own limit.
	for range scimTokenRequestLimit - 1 {
		require.Equal(t, http.StatusOK, do("192.0.2.3", token).Code)
	}
	assert.Equal(t, http.StatusTooManyRequests, do("192.0.2.4", token).Code)

	// A token added later counts once the list is read again, and a failed
	// read keeps the last list.
	added := sha256.Sum256([]byte("hscim_added"))
	active = append(active, added[:])
	assert.Equal(t, http.StatusTooManyRequests, do("192.0.2.2", "hscim_added").Code)
	now = now.Add(scimTokenRefresh)
	assert.Equal(t, http.StatusOK, do("192.0.2.2", "hscim_added").Code)
	listErr = errors.New("no database")
	now = now.Add(scimTokenRefresh)
	assert.Equal(t, http.StatusOK, do("192.0.2.2", "hscim_added").Code)

	// After a failed read the list is read again sooner.
	later := sha256.Sum256([]byte("hscim_later"))
	active = append(active, later[:])
	listErr = nil
	assert.Equal(t, http.StatusTooManyRequests, do("192.0.2.2", "hscim_later").Code)
	now = now.Add(scimTokenRetry)
	assert.Equal(t, http.StatusOK, do("192.0.2.2", "hscim_later").Code)

	// Without a client address a request cannot be limited, so it is refused.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/scim/v2/x/Users", nil))
	assert.Equal(t, http.StatusInternalServerError, w.Code)
}

// The request that happens to read the list cannot cancel the read.
func TestLimitScim_cancelledRequest(t *testing.T) {
	const token = "hscim_active"
	digest := sha256.Sum256([]byte(token))
	s, err := newScimRateLimit(func(ctx context.Context) ([][]byte, error) {
		if _, ok := ctx.Deadline(); !ok {
			return nil, errors.New("the read has no timeout")
		}
		return [][]byte{digest[:]}, ctx.Err()
	}, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Shutdown() })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, ok := s.activeToken(ctx, "Bearer "+token)
	assert.True(t, ok)
}
