// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimconfig

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServeHTTP(t *testing.T) {
	w := httptest.NewRecorder()
	ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	assert.Equal(t, http.StatusOK, w.Code)
	var doc struct {
		Patch, Bulk struct{ Supported bool }
		Filter      struct{ MaxResults int }
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &doc))
	assert.True(t, doc.Patch.Supported)
	assert.False(t, doc.Bulk.Supported)
	assert.Equal(t, MaxResults, doc.Filter.MaxResults)

	w = httptest.NewRecorder()
	ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", nil))
	assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
}
