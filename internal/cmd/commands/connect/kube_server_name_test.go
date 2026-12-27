// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"os"
	"strings"
	"testing"

	"github.com/paktek123/hadd/api/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tls-server-name is -host, then the brokered kubeconfig's own name, then
// the endpoint host.
func TestPrepareKubeconfigServerName(t *testing.T) {
	cfg := map[string]any{
		"clusters":        []any{map[string]any{"name": "c", "cluster": map[string]any{"server": "https://10.0.0.5:6443", "tls-server-name": "kubernetes.default.svc"}}},
		"users":           []any{map[string]any{"name": "u", "user": map[string]any{"token": "fake-token"}}},
		"contexts":        []any{map[string]any{"name": "x", "context": map[string]any{"cluster": "c", "user": "u"}}},
		"current-context": "x",
	}
	for _, tc := range []struct{ host, want string }{
		{"", "tls-server-name: kubernetes.default.svc"},
		{"api.example.com", "tls-server-name: api.example.com"},
	} {
		f := &kubeFlags{flagKubeScheme: "https", flagKubeHost: tc.host}
		in, err := f.prepareKubeconfig("kubernetes://10.0.0.5:6443", "127.0.0.1:45000", []*targets.SessionCredential{jsonCred(cfg)})
		require.NoError(t, err)
		require.NotNil(t, in)
		b, err := os.ReadFile(strings.TrimPrefix(in.Env[0], "KUBECONFIG="))
		require.NoError(t, err)
		assert.Contains(t, string(b), tc.want)
		require.NoError(t, in.Cleanup())
	}
}
