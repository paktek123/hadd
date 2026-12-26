// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequestscmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// aliasController resolves the alias "prod-db" and records every request.
func aliasController(t *testing.T) (*httptest.Server, func() []seenRequest) {
	t.Helper()
	var mu sync.Mutex
	var seen []seenRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := seenRequest{method: r.Method, path: r.URL.Path}
		m := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&m)
		s.body = m
		mu.Lock()
		seen = append(seen, s)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/targets/prod-db":
			_, _ = w.Write([]byte(`{"id":"tssh_1234567890","type":"ssh"}`))
		case "/v1/access-requests":
			_, _ = w.Write([]byte(itemJSON))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"kind":"NotFound","message":"secret detail"}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []seenRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]seenRequest(nil), seen...)
	}
}

func TestCreateWithTargetSendsOnlyIds(t *testing.T) {
	srv, seen := aliasController(t)
	code, ui := runCmd(t, "create", srv.URL, "-scope-id", "p_1234567890", "-target", "prod-db", "-target", "ttcp_abcdefghij")
	require.Equal(t, 0, code, ui.ErrorWriter.String())
	reqs := seen()
	require.Len(t, reqs, 2)
	assert.Equal(t, []any{
		"ids=tssh_1234567890;type=target;actions=authorize-session",
		"ids=ttcp_abcdefghij;type=target;actions=authorize-session",
	}, reqs[1].body["grants"])
	b, err := json.Marshal(reqs[1].body)
	require.NoError(t, err)
	assert.NotContains(t, string(b), "prod-db")
	assert.Contains(t, ui.ErrorWriter.String(), "alias prod-db -> tssh_1234567890")
}

func TestCreateWithUnresolvedTargetSendsNoRequest(t *testing.T) {
	for _, v := range []string{"missing", "ids=ttcp_1234567890", "..", "a/b"} {
		srv, seen := aliasController(t)
		code, ui := runCmd(t, "create", srv.URL, "-scope-id", "p_1234567890", "-target", v)
		assert.NotEqual(t, 0, code, v)
		for _, r := range seen() {
			assert.NotEqual(t, "/v1/access-requests", r.path, v)
		}
		assert.NotContains(t, ui.ErrorWriter.String(), "secret detail", v)
	}
}
