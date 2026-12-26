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

// The two usual Vault shapes of a token credential are accepted: a KV version 2
// secret and a Kubernetes secrets engine reply.
func TestPrepareKubeconfigVaultShapes(t *testing.T) {
	for name, cred := range map[string]map[string]any{
		"kv-v2":             {"data": map[string]any{"token": "fake-token"}, "metadata": map[string]any{"version": 1}},
		"kubernetes-engine": {"service_account_name": "a", "service_account_namespace": "b", "service_account_token": "fake-token"},
	} {
		f := &kubeFlags{flagKubeScheme: "https"}
		in, err := f.prepareKubeconfig("tcp://k8s.example.com:6443", "127.0.0.1:45000", []*targets.SessionCredential{jsonCred(cred)})
		require.NoError(t, err, name)
		require.NotNil(t, in, name)
		b, err := os.ReadFile(strings.TrimPrefix(in.Env[0], "KUBECONFIG="))
		require.NoError(t, err)
		assert.Contains(t, string(b), "token: fake-token", name)
		require.NoError(t, in.Cleanup())
	}
}

// Only a map that is exactly "data" and "metadata" objects is unwrapped. The
// shapes here are fixtures after Vault's documented reply, not a recording.
func TestKubeCredentialMapUnwrapGuards(t *testing.T) {
	data := map[string]any{"token": "fake-token"}
	meta := map[string]any{"version": 1}
	assert.Equal(t, data, kubeCredentialMap(jsonCred(map[string]any{"data": data, "metadata": meta})))
	for name, cred := range map[string]map[string]any{
		"third key":          {"data": data, "metadata": meta, "kubeconfig": "x"},
		"no metadata":        {"data": data, "other": meta},
		"data not a map":     {"data": "x", "metadata": meta},
		"metadata not a map": {"data": data, "metadata": "x"},
		"data alone":         {"data": data},
	} {
		assert.Equal(t, cred, kubeCredentialMap(jsonCred(cred)), name)
	}
}
