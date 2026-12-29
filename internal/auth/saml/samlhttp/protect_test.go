// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package samlhttp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProtect(t *testing.T) {
	// A listener's custom response headers are set as the status is written.
	overwriting := func(status int) http.Handler {
		return Protect(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			w.Header().Set("Referrer-Policy", "unsafe-url")
			w.Header().Set("X-Frame-Options", "SAMEORIGIN")
			w.Header().Set("Cache-Control", "public")
			w.WriteHeader(status)
		}))
	}
	get := func(h http.Handler, path string) http.Header {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Header()
	}
	const base = "/v1/auth-methods/amsaml_1234567890:authenticate:"

	header := get(overwriting(http.StatusOK), base+"callback")
	assert.Equal(t, []string{"default-src 'self'", contentSecurityPolicy}, header.Values("Content-Security-Policy"), "both are enforced")
	assert.Equal(t, "same-origin", header.Get("Referrer-Policy"))
	assert.Equal(t, "DENY", header.Get("X-Frame-Options"))
	assert.Equal(t, "no-store", header.Get("Cache-Control"))

	assert.Equal(t, "no-referrer", get(overwriting(http.StatusUnauthorized), base+"callback").Get("Referrer-Policy"))
	assert.Equal(t, "no-referrer", get(overwriting(http.StatusOK), base+"begin").Get("Referrer-Policy"))

	header = get(overwriting(http.StatusOK), "/v1/auth-methods/amsaml_1234567890")
	assert.Equal(t, []string{"default-src 'self'"}, header.Values("Content-Security-Policy"), "other routes are not touched")
	assert.Equal(t, "public", header.Get("Cache-Control"))

	// A response that only writes a body is covered too.
	header = get(Protect(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("x"))
	})), base+"confirm")
	assert.Equal(t, []string{contentSecurityPolicy}, header.Values("Content-Security-Policy"))
}
