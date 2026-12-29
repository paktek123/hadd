// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseRefusesNestedRuleStanzas(t *testing.T) {
	for _, in := range []string{
		`controller { name = "c" masking_rules "a" { detector = "x" } }`,
		`worker { guardrail_rules "a" { pattern = "x" } }`,
		`events { masking_rules "a" {} }`,
	} {
		_, err := Parse(in)
		assert.ErrorContains(t, err, "must be a top-level block", in)
	}
	_, err := Parse(`controller { name = "c" analyzer_rules "a" {} }`)
	assert.ErrorContains(t, err, "not yet supported")
}
