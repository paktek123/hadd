// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targetscmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hashicorp/cli"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A combined certificate and key file is refused before a request is built.
func TestCACertificateWithPrivateKeyIsNotSent(t *testing.T) {
	combined := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nCANARYKEY\n-----END PRIVATE KEY-----\n"
	file := filepath.Join(t.TempDir(), "combined.pem")
	require.NoError(t, os.WriteFile(file, []byte(combined), 0o600))

	for _, value := range []string{combined, "file://" + file} {
		ui := cli.NewMockUi()
		var opts []targets.Option
		httpCmd := &HttpCommand{Command: base.NewCommand(ui)}
		httpCmd.flagUpstreamCaCertificate = value
		assert.False(t, extraHttpFlagsHandlingFuncImpl(httpCmd, nil, &opts))

		kubeCmd := &KubernetesCommand{Command: base.NewCommand(ui)}
		kubeCmd.flagKubeCaCertificate = value
		assert.False(t, extraKubernetesFlagsHandlingFuncImpl(kubeCmd, nil, &opts))

		assert.Contains(t, ui.ErrorWriter.String(), "contains a private key")
		assert.NotContains(t, ui.ErrorWriter.String()+ui.OutputWriter.String(), "CANARYKEY")
		assert.Empty(t, opts)
	}
}
