// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"strings"
	"testing"

	"github.com/paktek123/hadd/api/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrepareWorkerKubeconfig(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	cert := []byte("certificate")
	flags := func() *kubeFlags {
		return &kubeFlags{flagKubeStyle: "kubectl", flagKubeScheme: "https"}
	}

	in, err := flags().prepareWorkerKubeconfig("s_123", "127.0.0.1:1234", cert, key, nil)
	require.NoError(t, err)
	require.Len(t, in.Env, 1)
	file := strings.TrimPrefix(in.Env[0], "KUBECONFIG=")
	content, err := os.ReadFile(file)
	require.NoError(t, err)
	assert.Contains(t, string(content), "https://127.0.0.1:1234")
	assert.Contains(t, string(content), "s_123")
	assert.Contains(t, string(content), "client-key-data")
	assert.NotContains(t, string(content), "token")
	require.NoError(t, in.Cleanup())
	assert.NoFileExists(t, file)

	refused := map[string]func(*kubeFlags) (*kubeExecInputs, error){
		"no session id": func(f *kubeFlags) (*kubeExecInputs, error) {
			return f.prepareWorkerKubeconfig("", "127.0.0.1:1", cert, key, nil)
		},
		"no certificate": func(f *kubeFlags) (*kubeExecInputs, error) {
			return f.prepareWorkerKubeconfig("s_123", "127.0.0.1:1", nil, key, nil)
		},
		"short key": func(f *kubeFlags) (*kubeExecInputs, error) {
			return f.prepareWorkerKubeconfig("s_123", "127.0.0.1:1", cert, key[:8], nil)
		},
		"brokered too": func(f *kubeFlags) (*kubeExecInputs, error) {
			return f.prepareWorkerKubeconfig("s_123", "127.0.0.1:1", cert, key, []*targets.SessionCredential{{}})
		},
		"other style": func(f *kubeFlags) (*kubeExecInputs, error) {
			f.flagKubeStyle = "curl"
			return f.prepareWorkerKubeconfig("s_123", "127.0.0.1:1", cert, key, nil)
		},
		"http": func(f *kubeFlags) (*kubeExecInputs, error) {
			f.flagKubeScheme = "http"
			return f.prepareWorkerKubeconfig("s_123", "127.0.0.1:1", cert, key, nil)
		},
		"host": func(f *kubeFlags) (*kubeExecInputs, error) {
			f.flagKubeHost = "example.test"
			return f.prepareWorkerKubeconfig("s_123", "127.0.0.1:1", cert, key, nil)
		},
	}
	for name, prepare := range refused {
		t.Run(name, func(t *testing.T) {
			in, err := prepare(flags())
			require.Error(t, err)
			assert.Nil(t, in)
		})
	}
}
