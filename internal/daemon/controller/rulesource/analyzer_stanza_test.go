// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"testing"

	"github.com/hashicorp/hcl"
	"github.com/paktek123/hadd/internal/aianalyzer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnalyzerPolicy(t *testing.T) {
	decode := func(t *testing.T, config string) []AnalyzerStanza {
		t.Helper()
		var out struct {
			Rules []AnalyzerStanza `hcl:"analyzer_rules"`
		}
		require.NoError(t, hcl.Decode(&out, config))
		return out.Rules
	}

	stanzas := decode(t, `
analyzer_rules "prod" {
  target_ids = ["ttcp_1234567890"]
  triggers   = ["delete", "drop"]
  low        = "allow"
  medium     = "warn"
  high       = "block"
}
analyzer_rules "other" {
  target_ids     = ["tssh_1234567890"]
  all_statements = true
  low            = "allow"
  medium         = "allow"
  high           = "warn"
}`)
	p, err := AnalyzerPolicy(stanzas)
	require.NoError(t, err)
	_, table, ok := p.ForTarget("ttcp_1234567890")
	require.True(t, ok)
	assert.Equal(t, aianalyzer.ActionBlock, table.Action(aianalyzer.LevelHigh))
	_, _, ok = p.ForTarget("tssh_1234567890")
	assert.True(t, ok)

	// A misspelt key is ignored by HCL, so the stanza must be incomplete
	// without it.
	for name, config := range map[string]string{
		"bad target id":     `analyzer_rules "a" { target_ids = ["prod"] triggers = ["drop"] low = "allow" medium = "warn" high = "block" }`,
		"misspelt triggers": `analyzer_rules "a" { all_targets = true trigers = ["drop"] low = "allow" medium = "warn" high = "block" }`,
		"misspelt level":    `analyzer_rules "a" { all_targets = true triggers = ["drop"] low = "allow" medium = "warn" hihg = "block" }`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := AnalyzerPolicy(decode(t, config))
			assert.Error(t, err)
		})
	}

	_, err = AnalyzerPolicy(nil)
	assert.ErrorIs(t, err, aianalyzer.ErrInvalidPolicy)
}
