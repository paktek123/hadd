// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const minimalControllerHCL = `
controller {
  name = "c"
  description = "d"
  database { url = "postgres://user:fake@localhost/db" }
}
`

// TestRuleSetStanzasAreRefused checks that a stanza nothing enforces fails the
// load instead of being silently ignored.
func TestRuleSetStanzasAreRefused(t *testing.T) {
	_, err := Parse(minimalControllerHCL + `analyzer_rules "r" { all_targets = true }`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "analyzer_rules: not yet supported")
}

func TestRuleSetStanzasAbsentParses(t *testing.T) {
	c, err := Parse(minimalControllerHCL)
	require.NoError(t, err)
	assert.Nil(t, c.RuleSets)
}

func TestRuleSetStanzasParse(t *testing.T) {
	c, err := Parse(minimalControllerHCL + `
masking_rules {
  required_for = ["tssh_1234567890"]
  rule "ssn" {
    detector = "us_ssn"
    applies_to { target_ids = ["tssh_1234567890"] }
  }
  rule "key" {
    detector    = "regex"
    regex       = "k-[0-9]{4}"
    replacement = "[key]"
    applies_to { all_targets = true }
  }
}
guardrail_rules {
  required_for = "all-targets"
  rule "no-rm" {
    match   = "regexp"
    pattern = "rm -rf"
    action  = "deny"
    message = "not allowed"
    applies_to { all_targets = true }
  }
}
`)
	require.NoError(t, err)
	require.NotNil(t, c.RuleSets)
	require.Len(t, c.RuleSets.Masking.Rules, 2)
	assert.Equal(t, "ssn", c.RuleSets.Masking.Rules[0].Id)
	assert.Equal(t, []string{"tssh_1234567890"}, c.RuleSets.Masking.Rules[0].AppliesTo.TargetIds)
	assert.True(t, c.RuleSets.Masking.Rules[1].AppliesTo.AllTargets)
	require.Len(t, c.RuleSets.Guardrails.Rules, 1)
	assert.Equal(t, "all-targets", c.RuleSets.Guardrails.RequiredFor)
}

// A stanza that would protect nothing is refused, and the error never holds the
// pattern.
func TestRuleSetStanzasInvalid(t *testing.T) {
	const rule = `rule "r" { regex = "canary-pattern" applies_to { all_targets = true } }`
	for name, block := range map[string]string{
		"no required_for":  `masking_rules { ` + rule + ` }`,
		"no rules":         `masking_rules { required_for = "all-targets" }`,
		"labelled block":   `masking_rules "a" { required_for = "all-targets" ` + rule + ` }`,
		"two blocks":       `masking_rules { required_for = "all-targets" ` + rule + ` } masking_rules { required_for = "all-targets" ` + rule + ` }`,
		"unknown key":      `masking_rules { required_for = "all-targets" requird_for = "x" ` + rule + ` }`,
		"unknown rule key": `masking_rules { required_for = "all-targets" rule "r" { regexp = "canary-pattern" applies_to { all_targets = true } } }`,
		"unknown selector": `masking_rules { required_for = "all-targets" rule "r" { regex = "canary-pattern" applies_to { all_target = true } } }`,
		"no applies_to":    `masking_rules { required_for = "all-targets" rule "r" { regex = "canary-pattern" } }`,
		"scope selector":   `masking_rules { required_for = "all-targets" rule "r" { regex = "canary-pattern" applies_to { scope_ids = ["p_1"] } } }`,
		"role selector":    `masking_rules { required_for = "all-targets" rule "r" { regex = "canary-pattern" applies_to { all_targets = true role_ids = ["r_1"] } } }`,
		"duplicate id":     `masking_rules { required_for = "all-targets" ` + rule + ` ` + rule + ` }`,
		"bad id":           `masking_rules { required_for = "all-targets" rule "a b" { regex = "canary-pattern" applies_to { all_targets = true } } }`,
		"duplicate key":    `guardrail_rules { required_for = "all-targets" rule "r" { pattern = "canary-pattern" pattern = "x" applies_to { all_targets = true } } }`,
		"wrong type":       `guardrail_rules { required_for = "all-targets" rule "r" { pattern = ["canary-pattern"] applies_to { all_targets = true } } }`,
		"require_review":   `guardrail_rules { required_for = "all-targets" rule "r" { pattern = "canary-pattern" action = "require_review" applies_to { all_targets = true } } }`,
		"no controller":    `nope`,
	} {
		in := minimalControllerHCL + block
		if name == "no controller" {
			in = `masking_rules { required_for = "all-targets" ` + rule + ` }`
		}
		_, err := Parse(in)
		require.Error(t, err, name)
		assert.NotContains(t, err.Error(), "canary-pattern", name)
	}
}
