// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"testing"

	"github.com/paktek123/hadd/internal/daemon/controller/rulesource"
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

func TestAnalyzerStanzasParse(t *testing.T) {
	const rule = `analyzer_rules "db" {
  target_ids = ["tssh_1234567890"]
  triggers   = ["drop"]
  low        = "allow"
  medium     = "warn"
  high       = "block"
}
`
	c, err := Parse(minimalControllerHCL + rule)
	require.NoError(t, err)
	require.Len(t, c.RuleSets.Analyzer, 1)
	assert.Equal(t, "db", c.RuleSets.Analyzer[0].Id)
	assert.Equal(t, "block", c.RuleSets.Analyzer[0].High)

	for name, block := range map[string]string{
		"unknown key":   `analyzer_rules "a" { hgih = "block" }`,
		"no label":      `analyzer_rules { high = "block" }`,
		"duplicate":     rule + rule,
		"wrong type":    `analyzer_rules "a" { triggers = "drop" }`,
		"duplicate key": `analyzer_rules "a" { high = "block" high = "allow" }`,
	} {
		_, err := Parse(minimalControllerHCL + block)
		assert.Error(t, err, name)
	}
}

func TestAnalyzerModelParse(t *testing.T) {
	const worker = `worker { name = "w" }
`
	t.Setenv("TEST_ANALYZER_KEY", "fake-key")
	c, err := Parse(worker + `analyzer_model { api_key = "env://TEST_ANALYZER_KEY" model = "m" }`)
	require.NoError(t, err)
	assert.Equal(t, &AnalyzerModel{ApiKey: "fake-key", Model: "m"}, c.AnalyzerModel)

	for name, in := range map[string]string{
		"no worker":   `analyzer_model { api_key = "fake-key" }`,
		"no key":      worker + `analyzer_model { model = "m" }`,
		"unset key":   worker + `analyzer_model { api_key = "env://TEST_ANALYZER_UNSET" }`,
		"unknown key": worker + `analyzer_model { api_key = "fake-key" url = "x" }`,
		"two blocks":  worker + `analyzer_model { api_key = "fake-key" } analyzer_model { api_key = "fake-key" }`,
		"nested":      `worker { name = "w" analyzer_model { api_key = "fake-key" } }`,
	} {
		_, err := Parse(in)
		require.Error(t, err, name)
		assert.NotContains(t, err.Error(), "fake-key", name)
	}
}

func TestRuleSetStanzasAbsentParses(t *testing.T) {
	c, err := Parse(minimalControllerHCL)
	require.NoError(t, err)
	assert.Nil(t, c.RuleSets)
}

func TestRuleSetStanzasParse(t *testing.T) {
	c, err := Parse(minimalControllerHCL + `
masking_rules {
  required_for = ["tssh_1234567890", "tssh_2234567890"]
  rule "ssn" {
    detector = "us_ssn"
    applies_to { target_ids = ["tssh_1234567890"] }
  }
  rule "key" {
    detector    = "regex"
    regex       = "k-[0-9]{4}"
    replacement = "[key]"
    applies_to { target_ids = ["tssh_2234567890"] }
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
	assert.Equal(t, []string{"tssh_2234567890"}, c.RuleSets.Masking.Rules[1].AppliesTo.TargetIds)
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

// A rule is given to workers only for the targets in required_for, so one that
// applies beyond them is refused.
func TestRuleSetStanzasBeyondRequiredFor(t *testing.T) {
	for _, kind := range []string{"masking_rules", "guardrail_rules"} {
		body := `detector = "regex" regex = "x"`
		if kind == "guardrail_rules" {
			body = `match = "prefix" pattern = "x" action = "deny"`
		}
		parse := func(requiredFor, appliesTo string) error {
			_, err := Parse(minimalControllerHCL + kind + ` { required_for = ` + requiredFor +
				` rule "r" { ` + body + ` applies_to { ` + appliesTo + ` } } }`)
			return err
		}
		const a, b = `"tssh_1234567890"`, `"tssh_2234567890"`
		assert.ErrorContains(t, parse("["+a+"]", `all_targets = true`), "all_targets needs required_for", kind)
		assert.ErrorContains(t, parse("["+a+"]", `target_ids = [`+b+`]`), "not in required_for", kind)
		assert.ErrorContains(t, parse("["+a+"]", `target_ids = [`+a+`, `+b+`]`), "not in required_for", kind)
		assert.NoError(t, parse("["+a+"]", `target_ids = [`+a+`]`), kind)
		assert.NoError(t, parse("["+a+","+b+"]", `target_ids = [`+b+`]`), kind)
		assert.NoError(t, parse(`"all-targets"`, `all_targets = true`), kind)
		assert.NoError(t, parse(`"all-targets"`, `target_ids = [`+b+`]`), kind)
	}
}

// require_review is accepted; workers enforce it.
func TestRuleSetStanzasRequireReview(t *testing.T) {
	c, err := Parse(minimalControllerHCL + `guardrail_rules { required_for = "all-targets" rule "r" { match = "prefix" pattern = "reboot" action = "require_review" applies_to { all_targets = true } } }`)
	require.NoError(t, err)
	_, _, err = rulesource.GuardrailSource(c.RuleSets.Guardrails.Rules, c.RuleSets.Guardrails.RequiredFor)
	require.NoError(t, err)
}
