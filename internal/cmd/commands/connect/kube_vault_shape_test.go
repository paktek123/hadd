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
	assert.Equal(t, data, kubeCredentialMap(jsonCred(map[string]any{"data": data, "metadata": meta}), false))
	for name, cred := range map[string]map[string]any{
		"third key":          {"data": data, "metadata": meta, "kubeconfig": "x"},
		"no metadata":        {"data": data, "other": meta},
		"data not a map":     {"data": "x", "metadata": meta},
		"metadata not a map": {"data": data, "metadata": "x"},
		"data alone":         {"data": data},
	} {
		assert.Equal(t, cred, kubeCredentialMap(jsonCred(cred), false), name)
	}
}

// vaultCred is a credential as a Vault generic library returns it: the source
// has no credential type.
func vaultCred(decoded map[string]any) *targets.SessionCredential {
	return &targets.SessionCredential{
		CredentialSource: &targets.CredentialSource{Id: "clvlt_1234567890", Type: "vault-generic"},
		Secret:           &targets.SessionSecret{Decoded: decoded},
	}
}

// A kubernetes target accepts the untyped reply of a Vault generic library.
func TestPrepareKubeconfigVaultGenericLibrary(t *testing.T) {
	trusted := func() *kubeFlags {
		return &kubeFlags{flagKubeScheme: "https", trust: &kubeTrust{caCertificate: "fake-ca-pem", serverName: "k8s.example.com"}}
	}
	prepare := func(f *kubeFlags, creds ...*targets.SessionCredential) (*kubeExecInputs, error) {
		return f.prepareKubeconfig("tcp://k8s.example.com:6443", "127.0.0.1:45000", creds)
	}
	engine := map[string]any{"service_account_name": "a", "service_account_namespace": "b", "service_account_token": "fake-token"}

	for name, decoded := range map[string]map[string]any{
		"kubernetes engine": engine,
		"kv-v2":             {"data": map[string]any{"token": "fake-token"}, "metadata": map[string]any{"version": 1}},
	} {
		c := vaultCred(decoded)
		in, err := prepare(trusted(), c)
		require.NoError(t, err, name)
		require.NotNil(t, in, name)
		assert.Same(t, c, in.Used, name)
		b, err := os.ReadFile(strings.TrimPrefix(in.Env[0], "KUBECONFIG="))
		require.NoError(t, err)
		assert.Contains(t, string(b), "token: fake-token", name)
		require.NoError(t, in.Cleanup())
	}

	// Another secret from a generic library is left alone.
	in, err := prepare(trusted(), vaultCred(map[string]any{"username": "u", "password": "fake-password"}))
	require.NoError(t, err)
	assert.Nil(t, in)

	// Other target types keep their behaviour.
	in, err = prepare(&kubeFlags{flagKubeScheme: "https"}, vaultCred(engine))
	require.NoError(t, err)
	assert.Nil(t, in)

	_, err = prepare(trusted(), vaultCred(engine), jsonCred(map[string]any{"token": "fake-token"}))
	require.ErrorContains(t, err, "more than one kubernetes credential")

	_, err = prepare(trusted(), vaultCred(map[string]any{"service_account_token": ""}))
	require.ErrorContains(t, err, "non-empty")
}
