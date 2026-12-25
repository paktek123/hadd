// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kubecreds

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParse_TrustFieldOfTheWrongType(t *testing.T) {
	for _, field := range []string{"certificate-authority-data", "tls-server-name"} {
		for _, v := range []any{1, []any{"a"}, map[string]any{}, nil} {
			_, err := Parse(map[string]any{"kubeconfig": map[string]any{
				"current-context": "x",
				"contexts":        []any{map[string]any{"name": "x", "context": map[string]any{"cluster": "c", "user": "u"}}},
				"clusters":        []any{map[string]any{"name": "c", "cluster": map[string]any{"server": "https://example.com", field: v}}},
				"users":           []any{map[string]any{"name": "u", "user": map[string]any{"token": "fake"}}},
			}})
			assert.ErrorContains(t, err, field+" must be a string")
		}
	}
}
