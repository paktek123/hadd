// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package credentialstorescmd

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

// TLS verification must be sent when passed, either way, and only then.
func TestVaultUpdateSendsTlsSkipVerifyOnlyWhenPassed(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want any
		sent bool
	}{
		{name: "not passed", args: []string{"-description", "d"}},
		{name: "turn on", args: []string{"-vault-tls-skip-verify"}, want: true, sent: true},
		{name: "turn off", args: []string{"-vault-tls-skip-verify=false"}, want: false, sent: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body []byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ = io.ReadAll(r.Body)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"csvlt_1234567890","type":"vault"}`))
			}))
			t.Cleanup(srv.Close)
			t.Setenv("VAULT_STORE_TEST_TOKEN", "at_1234567890_fake")

			ui := cli.NewMockUi()
			cmd := &VaultCommand{Command: base.NewCommand(ui), Func: "update"}
			args := append([]string{
				"-addr", srv.URL, "-token", "env://VAULT_STORE_TEST_TOKEN", "-keyring-type", "none",
				"-id", "csvlt_1234567890", "-version", "1",
			}, tt.args...)
			require.Zero(t, cmd.Run(args), ui.ErrorWriter.String())

			var req struct {
				Attributes map[string]any `json:"attributes"`
			}
			require.NoError(t, json.Unmarshal(body, &req))
			got, sent := req.Attributes["tls_skip_verify"]
			assert.Equal(t, tt.sent, sent)
			assert.Equal(t, tt.want, got)
		})
	}
}
