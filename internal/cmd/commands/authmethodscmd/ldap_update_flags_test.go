// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package authmethodscmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/cli"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An update must only change what the user passed.
func TestLdapUpdateSendsOnlyPassedSettings(t *testing.T) {
	settings := []string{"start_tls", "insecure_tls", "discover_dn", "anon_group_search", "enable_groups", "use_token_groups", "maximum_page_size"}
	tests := []struct {
		name string
		args []string
		want map[string]any
	}{
		{name: "description only", args: []string{"-description", "d"}, want: map[string]any{}},
		{name: "turn on", args: []string{"-start-tls"}, want: map[string]any{"start_tls": true}},
		{name: "turn off", args: []string{"-start-tls=false"}, want: map[string]any{"start_tls": false}},
		{
			name: "all",
			args: []string{"-start-tls", "-insecure-tls=false", "-discover-dn", "-anon-group-search", "-enable-groups", "-use-token-groups", "-max-page-size", "5"},
			want: map[string]any{"start_tls": true, "insecure_tls": false, "discover_dn": true, "anon_group_search": true, "enable_groups": true, "use_token_groups": true, "maximum_page_size": float64(5)},
		},
		{name: "reset page size", args: []string{"-max-page-size", "0"}, want: map[string]any{"maximum_page_size": nil}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body []byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ = io.ReadAll(r.Body)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"amldap_1234567890","type":"ldap"}`))
			}))
			t.Cleanup(srv.Close)
			t.Setenv("LDAP_TEST_TOKEN", "at_1234567890_fake")

			ui := cli.NewMockUi()
			cmd := &LdapCommand{Command: base.NewCommand(ui), Func: "update"}
			args := append([]string{
				"-addr", srv.URL, "-token", "env://LDAP_TEST_TOKEN", "-keyring-type", "none",
				"-id", "amldap_1234567890", "-version", "1",
			}, tt.args...)
			require.Zero(t, cmd.Run(args), ui.ErrorWriter.String())

			var req struct {
				Attributes map[string]any `json:"attributes"`
			}
			require.NoError(t, json.Unmarshal(body, &req))
			got := map[string]any{}
			for _, k := range settings {
				if v, ok := req.Attributes[k]; ok {
					got[k] = v
				}
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
