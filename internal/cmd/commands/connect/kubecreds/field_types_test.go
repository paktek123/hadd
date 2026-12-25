// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kubecreds

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse_TrustFieldOfTheWrongType(t *testing.T) {
	const cfg = `
current-context: x
contexts: [{name: x, context: {cluster: c, user: u}}]
clusters: [{name: c, cluster: {server: "https://example.com", %s}}]
users: [{name: u, user: {token: fake}}]
`
	// The control shows the document itself parses.
	_, err := Parse(map[string]any{"kubeconfig": fmt.Sprintf(cfg, `tls-server-name: a`)})
	require.NoError(t, err)
	for _, field := range []string{"certificate-authority-data", "tls-server-name"} {
		for _, v := range []string{"1", "[a]", "{}", "null"} {
			_, err := Parse(map[string]any{"kubeconfig": fmt.Sprintf(cfg, field+": "+v)})
			assert.ErrorContains(t, err, field+" must be a string", v)
		}
	}
}
