// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authmethodscmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/cli"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScimCommand(t *testing.T) {
	const amId = "amoidc_1234567890"
	tests := []struct {
		fn, response, wantRequest, wantBody, wantOutput string
		args                                            []string
	}{
		{
			fn:          "create-scim-token",
			args:        []string{"-lifetime", "1h"},
			response:    `{"token_id":"scimtok_1","token":"hscim_fake","base_url":"https://hadd.example.com/scim/v2/s","expiration_time":"2030-01-01T00:00:00Z"}`,
			wantRequest: "POST /v1/auth-methods/" + amId + ":create-scim-token",
			wantBody:    `{"lifetime_seconds":3600}`,
			wantOutput:  "Token:    hscim_fake",
		},
		{
			fn:          "list-scim-tokens",
			response:    `{"base_url":"https://hadd.example.com/scim/v2/s","tokens":[{"id":"scimtok_1","expiration_time":"2000-01-01T00:00:00Z"}]}`,
			wantRequest: "GET /v1/auth-methods/" + amId + ":list-scim-tokens",
			wantOutput:  "State:   expired",
		},
		{
			fn:          "revoke-scim-token",
			args:        []string{"-token-id", "scimtok_1"},
			response:    `{}`,
			wantRequest: "POST /v1/auth-methods/" + amId + ":revoke-scim-token",
			wantBody:    `{"token_id":"scimtok_1"}`,
			wantOutput:  "revoked",
		},
	}
	for _, tt := range tests {
		t.Run(tt.fn, func(t *testing.T) {
			var request string
			var body []byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				request = r.Method + " " + r.URL.Path
				body, _ = io.ReadAll(r.Body)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tt.response))
			}))
			t.Cleanup(srv.Close)
			t.Setenv("SCIM_TEST_TOKEN", "at_1234567890_fake")

			ui := cli.NewMockUi()
			cmd := &ScimCommand{Command: base.NewCommand(ui), Func: tt.fn}
			args := append([]string{"-addr", srv.URL, "-token", "env://SCIM_TEST_TOKEN", "-keyring-type", "none", "-id", amId}, tt.args...)
			require.Zero(t, cmd.Run(args), ui.ErrorWriter.String())
			assert.Equal(t, tt.wantRequest, request)
			if tt.wantBody != "" {
				assert.JSONEq(t, tt.wantBody, string(body))
			}
			assert.Contains(t, ui.OutputWriter.String(), tt.wantOutput)
		})
	}
}
