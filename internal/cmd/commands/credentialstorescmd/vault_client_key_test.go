// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package credentialstorescmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/hashicorp/cli"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The certificate and its key are separate flags and must be sent separately.
func TestVaultSendsClientCertificateKey(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	require.NoError(t, os.WriteFile(keyFile, []byte("key from file"), 0o600))

	tests := []struct {
		name string
		args []string
		want map[string]any
	}{
		{
			name: "both",
			args: []string{"-vault-client-certificate", "cert", "-vault-client-certificate-key", "key"},
			want: map[string]any{"client_certificate": "cert", "client_certificate_key": "key"},
		},
		{
			name: "key only, from a file",
			args: []string{"-vault-client-certificate-key", "file://" + keyFile},
			want: map[string]any{"client_certificate_key": "key from file"},
		},
		{
			name: "certificate only",
			args: []string{"-vault-client-certificate", "cert"},
			want: map[string]any{"client_certificate": "cert"},
		},
	}
	for _, fn := range []string{"create", "update"} {
		for _, tt := range tests {
			t.Run(fn+" "+tt.name, func(t *testing.T) {
				var body []byte
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, _ = io.ReadAll(r.Body)
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"id":"csvlt_1234567890","type":"vault"}`))
				}))
				t.Cleanup(srv.Close)
				t.Setenv("VAULT_STORE_TEST_TOKEN", "at_1234567890_fake")

				ui := cli.NewMockUi()
				cmd := &VaultCommand{Command: base.NewCommand(ui), Func: fn}
				args := []string{"-addr", srv.URL, "-token", "env://VAULT_STORE_TEST_TOKEN", "-keyring-type", "none"}
				if fn == "create" {
					args = append(args, "-scope-id", "p_1234567890")
				} else {
					args = append(args, "-id", "csvlt_1234567890", "-version", "1")
				}
				require.Zero(t, cmd.Run(append(args, tt.args...)), ui.ErrorWriter.String())

				var req struct {
					Attributes map[string]any `json:"attributes"`
				}
				require.NoError(t, json.Unmarshal(body, &req))
				got := map[string]any{}
				for _, k := range []string{"client_certificate", "client_certificate_key"} {
					if v, ok := req.Attributes[k]; ok {
						got[k] = v
					}
				}
				assert.Equal(t, tt.want, got)
			})
		}
	}
}
