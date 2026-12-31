// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnalyzerApiRules(t *testing.T) {
	for in, want := range map[string]bool{
		`controller { name = "c" }`:                            false,
		`controller { analyzer_api_rules = true name = "c" }`:  true,
		`controller { analyzer_api_rules = false name = "c" }`: false,
	} {
		got, err := Parse(in)
		require.NoError(t, err, in)
		require.NotNil(t, got.Controller, in)
		assert.Equal(t, want, got.Controller.AnalyzerApiRules, in)
	}
}
