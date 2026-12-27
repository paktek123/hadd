// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package requestaudit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOnlyTheFirstSegmentIsRecorded(t *testing.T) {
	for target, want := range map[string]string{
		"/":                          "/",
		"/api":                       "/api",
		"/api/reset/test-token":      "/api",
		"/api%2Ftest-token":          "/api",
		"/api%5Ctest-token":          "/api",
		"/api;jsessionid=test-token": "/api",
		"/api%3Fk=test-token":        "/api",
		"/api%23test-token":          "/api",
		"/api?k=test-token":          "/api",
		"//test-token/x":             "/",
		"/a%20b%0A/x":                "/a%20b%0A",
	} {
		r := httptest.NewRequest(http.MethodGet, "http://localhost"+target, nil)
		r.Header.Set("Authorization", "Bearer test-token")
		rec, err := New("s_1", "sc_1", r, http.StatusOK, 1, 2)
		require.NoError(t, err)
		assert.Equal(t, want, rec.PathPrefix, target)
		out, err := json.Marshal(rec)
		require.NoError(t, err)
		assert.NotContains(t, string(out), "test-token", target)
		assert.NotContains(t, string(out), "localhost", target)
	}
}

func TestLongValuesAreCut(t *testing.T) {
	for _, path := range []string{strings.Repeat("a", 5000), strings.Repeat("%20", 3000)} {
		r := httptest.NewRequest(strings.Repeat("M", 100), "http://localhost/"+path, nil)
		rec, err := New("s_1", "sc_1", r, http.StatusOK, 0, 0)
		require.NoError(t, err)
		assert.LessOrEqual(t, len(rec.PathPrefix), maxSegment)
		assert.Greater(t, len(rec.PathPrefix), maxSegment-3)
		assert.NotRegexp(t, `%.?$`, rec.PathPrefix)
		assert.Len(t, rec.Method, maxMethod)
	}
}

func TestNewRefuses(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	for _, err := range []error{
		second(New("", "sc_1", r, 200, 0, 0)),
		second(New("s_1", "", r, 200, 0, 0)),
		second(New("s_1", "sc_1", nil, 200, 0, 0)),
		second(New("s_1", "sc_1", r, 0, 0, 0)),
		second(New("s_1", "sc_1", r, 200, -1, 0)),
		second(New("s_1", "sc_1", r, 200, 0, -1)),
	} {
		assert.Error(t, err)
	}
}

func second(_ Record, err error) error { return err }
