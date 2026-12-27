// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"

	"github.com/paktek123/hadd/api/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKubeTargetTrustRefusesAMissingValue(t *testing.T) {
	for _, v := range [][2]string{{"", ""}, {"ca", ""}, {"", "kube.example.com"}} {
		_, err := kubeTargetTrust("kubernetes", v[0], v[1])
		assert.Error(t, err)
	}
	got, err := kubeTargetTrust("tcp", "", "")
	require.NoError(t, err)
	assert.Nil(t, got)
}

// The stored CA and server name replace what the credential and endpoint say.
func TestKubeconfigUsesTheStoredTargetTrust(t *testing.T) {
	trust, err := kubeTargetTrust("kubernetes", "fake-ca-pem", "kube.example.com")
	require.NoError(t, err)
	creds := []*targets.SessionCredential{jsonCred(map[string]any{"token": "fake-token"})}

	f := &kubeFlags{flagKubeScheme: "https", trust: trust}
	in, err := f.prepareKubeconfig("tcp://other.example.com:6443", "127.0.0.1:45000", creds)
	require.NoError(t, err)
	defer func() { require.NoError(t, in.Cleanup()) }()
	b, err := os.ReadFile(strings.TrimPrefix(in.Env[0], "KUBECONFIG="))
	require.NoError(t, err)
	assert.Contains(t, string(b), "tls-server-name: kube.example.com")
	assert.Contains(t, string(b), "certificate-authority-data: "+base64.StdEncoding.EncodeToString([]byte("fake-ca-pem")))
	assert.NotContains(t, string(b), "insecure-skip-tls-verify")

	f.flagKubeHost = "override.example.com"
	_, err = f.prepareKubeconfig("tcp://other.example.com:6443", "127.0.0.1:45000", creds)
	assert.ErrorContains(t, err, "-host cannot override")
}
