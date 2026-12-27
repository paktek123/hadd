// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequestscmd

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Whatever goes wrong while resolving an alias, the command says the same
// thing, exits the same way and files nothing.
func TestCreateWithTargetFailuresLookTheSame(t *testing.T) {
	respond := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}
	cases := map[string]http.HandlerFunc{
		"unknown alias":      respond(http.StatusNotFound, `{"kind":"NotFound","message":"secret detail"}`),
		"permission denied":  respond(http.StatusForbidden, `{"kind":"PermissionDenied","message":"secret detail"}`),
		"server error":       respond(http.StatusInternalServerError, `{"kind":"Internal","message":"secret detail"}`),
		"no id":              respond(http.StatusOK, `{"type":"ssh"}`),
		"empty id":           respond(http.StatusOK, `{"id":"","type":"ssh"}`),
		"id of another kind": respond(http.StatusOK, `{"id":"hst_1234567890"}`),
		"grant as id":        respond(http.StatusOK, `{"id":"tssh_1234567890;actions=*"}`),
		"not JSON":           respond(http.StatusOK, `secret detail`),
		"dropped connection": func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
	}
	for name, handler := range cases {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			var seen []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = append(seen, r.Method+" "+r.URL.Path)
				mu.Unlock()
				handler(w, r)
			}))
			t.Cleanup(srv.Close)

			code, ui := runCmd(t, "create", srv.URL, "-scope-id", "p_1234567890", "-target", "prod-db")

			assert.Equal(t, base.CommandUserError, code)
			assert.Equal(t, errTargetNotResolved.Error()+"\n", ui.ErrorWriter.String())
			assert.Empty(t, ui.OutputWriter.String())
			mu.Lock()
			defer mu.Unlock()
			require.NotEmpty(t, seen)
			for _, req := range seen {
				// The client may retry the lookup, but sends nothing else.
				assert.Equal(t, "GET /v1/targets/prod-db", req)
			}
		})
	}
}
