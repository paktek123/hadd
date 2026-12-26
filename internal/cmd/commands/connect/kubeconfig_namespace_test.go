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

func TestKubeNamespace(t *testing.T) {
	creds := []*targets.SessionCredential{jsonCred(map[string]any{"token": "test-token"})}

	t.Run("written into the context", func(t *testing.T) {
		f := &kubeFlags{flagKubeScheme: "https", flagKubeNamespace: "team-a"}
		in, err := f.prepareKubeconfig("tcp://k8s.example.com:6443", "127.0.0.1:4000", creds)
		require.NoError(t, err)
		defer func() { _ = in.Cleanup() }()
		b, err := os.ReadFile(strings.TrimPrefix(in.Env[0], "KUBECONFIG="))
		require.NoError(t, err)
		assert.Contains(t, string(b), "namespace: team-a")
	})
	t.Run("absent by default", func(t *testing.T) {
		f := &kubeFlags{flagKubeScheme: "https"}
		in, err := f.prepareKubeconfig("tcp://k8s.example.com:6443", "127.0.0.1:4000", creds)
		require.NoError(t, err)
		defer func() { _ = in.Cleanup() }()
		b, err := os.ReadFile(strings.TrimPrefix(in.Env[0], "KUBECONFIG="))
		require.NoError(t, err)
		assert.NotContains(t, string(b), "namespace")
	})
	t.Run("passed as a flag without a credential", func(t *testing.T) {
		f := &kubeFlags{flagKubeStyle: "kubectl", flagKubeScheme: "https", flagKubeNamespace: "team-a"}
		args, err := f.buildArgs(&Command{}, "4000", "127.0.0.1", "127.0.0.1:4000")
		require.NoError(t, err)
		assert.Equal(t, []string{"--server", "https://127.0.0.1:4000", "--namespace", "team-a"}, args)
	})
	t.Run("invalid names are refused", func(t *testing.T) {
		for _, ns := range []string{"Team", "-a", "a-", "a b", "a\nnamespace: b", strings.Repeat("a", 64)} {
			f := &kubeFlags{flagKubeStyle: "kubectl", flagKubeScheme: "https", flagKubeNamespace: ns}
			in, err := f.prepareKubeconfig("tcp://k8s.example.com:6443", "127.0.0.1:4000", creds)
			require.Error(t, err, ns)
			assert.Nil(t, in)
			_, err = f.buildArgs(&Command{}, "4000", "127.0.0.1", "127.0.0.1:4000")
			require.Error(t, err, ns)
		}
	})
}
