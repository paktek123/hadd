// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targetscmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mitchellh/cli"

	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKubernetesActionsFlagsHaveNoRecordingFlags(t *testing.T) {
	for action, flags := range extraKubernetesActionsFlagsMapFuncImpl() {
		assert.NotContains(t, flags, "enable-session-recording", action)
		assert.NotContains(t, flags, "storage-bucket-id", action)
	}
}

func TestKubernetesFlagsHandling(t *testing.T) {
	c := &KubernetesCommand{}
	c.flagDefaultPort = "6443"
	c.flagDefaultClientPort = "null"
	c.flagSessionConnectionLimit = "-1"
	var opts []targets.Option
	require.True(t, extraKubernetesFlagsHandlingFuncImpl(c, nil, &opts))
	assert.Len(t, opts, 3)

	empty := &KubernetesCommand{}
	var none []targets.Option
	require.True(t, extraKubernetesFlagsHandlingFuncImpl(empty, nil, &none))
	assert.Empty(t, none)
}

func TestKubernetesFlagsHandlingTable(t *testing.T) {
	cases := []struct {
		name    string
		set     func(c *KubernetesCommand)
		wantOk  bool
		wantLen int
	}{
		{"port not a number", func(c *KubernetesCommand) { c.flagDefaultPort = "abc" }, false, 0},
		{"port overflow", func(c *KubernetesCommand) { c.flagDefaultPort = "99999999999" }, false, 0},
		{"client port invalid", func(c *KubernetesCommand) { c.flagDefaultClientPort = "x" }, false, 0},
		{"session max integer", func(c *KubernetesCommand) { c.flagSessionMaxSeconds = "3600" }, true, 1},
		{"session max duration", func(c *KubernetesCommand) { c.flagSessionMaxSeconds = "1h" }, true, 1},
		{"session max null", func(c *KubernetesCommand) { c.flagSessionMaxSeconds = "null" }, true, 1},
		{"session max invalid", func(c *KubernetesCommand) { c.flagSessionMaxSeconds = "soon" }, false, 0},
		{"session max negative duration", func(c *KubernetesCommand) { c.flagSessionMaxSeconds = "-1h" }, false, 0},
		{"session max huge duration", func(c *KubernetesCommand) { c.flagSessionMaxSeconds = "2000000h" }, false, 0},
		{"connection limit invalid", func(c *KubernetesCommand) { c.flagSessionConnectionLimit = "many" }, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &KubernetesCommand{Command: base.NewCommand(cli.NewMockUi())}
			tc.set(c)
			var opts []targets.Option
			assert.Equal(t, tc.wantOk, extraKubernetesFlagsHandlingFuncImpl(c, nil, &opts))
			if tc.wantOk {
				assert.Len(t, opts, tc.wantLen)
			}
		})
	}
}

func TestKubernetesTrustFlags(t *testing.T) {
	const pem = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, []byte(pem), 0o600))
	t.Setenv("KUBE_TEST_CA", pem)
	t.Setenv("KUBE_TEST_EMPTY", "")

	for name, tc := range map[string]struct {
		ca      string
		wantOk  bool
		wantLen int
	}{
		"inline":       {pem, true, 2},
		"file":         {"file://" + path, true, 2},
		"env":          {"env://KUBE_TEST_CA", true, 2},
		"null":         {"null", true, 2},
		"missing file": {"file://" + path + ".none", false, 0},
		"empty":        {"env://KUBE_TEST_EMPTY", false, 0},
	} {
		t.Run(name, func(t *testing.T) {
			c := &KubernetesCommand{Command: base.NewCommand(cli.NewMockUi())}
			c.flagKubeCaCertificate = tc.ca
			c.flagKubeTlsServerName = "kube.example.com"
			var opts []targets.Option
			assert.Equal(t, tc.wantOk, extraKubernetesFlagsHandlingFuncImpl(c, nil, &opts))
			if tc.wantOk {
				assert.Len(t, opts, tc.wantLen)
			}
		})
	}
	// The flags register beside the CLI's own connection flags.
	// flagsOnce is shared by every target command, so the map is set here.
	old := flagsKubernetesMap
	t.Cleanup(func() { flagsKubernetesMap = old })
	flagsKubernetesMap = extraKubernetesActionsFlagsMapFuncImpl()
	for _, action := range []string{"create", "update"} {
		c := &KubernetesCommand{Command: base.NewCommand(cli.NewMockUi()), Func: action}
		require.NotPanics(t, func() {
			help := c.Flags().Help()
			assert.Contains(t, help, "-kube-ca-certificate")
			assert.Contains(t, help, "-kube-tls-server-name")
		}, action)
	}
}
