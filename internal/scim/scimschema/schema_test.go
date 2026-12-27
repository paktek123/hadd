// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimschema

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/paktek123/hadd/internal/scim/scimgroup"
	"github.com/paktek123/hadd/internal/scim/scimuser"
	"github.com/stretchr/testify/assert"
)

func TestDiscovery(t *testing.T) {
	for _, h := range []http.HandlerFunc{ResourceTypes, Schemas} {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(http.MethodGet, "/", nil))
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), `"totalResults":2`)
		assert.Contains(t, w.Body.String(), scimuser.Schema)
		assert.Contains(t, w.Body.String(), scimgroup.Schema)
		assert.NotContains(t, w.Body.String(), "password")

		w = httptest.NewRecorder()
		h(w, httptest.NewRequest(http.MethodGet, `/?filter=id+eq+"x"`, nil))
		assert.Equal(t, http.StatusForbidden, w.Code)

		w = httptest.NewRecorder()
		h(w, httptest.NewRequest(http.MethodPost, "/", nil))
		assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
	}
}
