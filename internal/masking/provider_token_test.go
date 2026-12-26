// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProviderTokenDetectors(t *testing.T) {
	fill := strings.Repeat("a1", 18)
	for _, v := range []string{"ghp_" + fill, "gho_" + fill, "ghs_" + fill, "github_pat_" + fill, "xoxb-" + fill, "xoxp-1234567890-abc"} {
		got := redactAll(t, "value "+v+" end")
		assert.NotContains(t, got, v, v[:4])
		assert.Contains(t, got, "[REDACTED:", v[:4])
		assert.Contains(t, got, " end", v[:4])
	}
	for _, v := range []string{"ghp_short", "xoxb-1", "ghx_" + fill, "github_path"} {
		assert.Equal(t, v+" end", redactAll(t, v+" end"))
	}
}
