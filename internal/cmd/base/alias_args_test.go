// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package base

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// An unset shell variable gives an empty first argument.
func TestExtractAliasFromArgsEmpty(t *testing.T) {
	alias, rest := ExtractAliasFromArgs([]string{"", "-id", "x"})
	assert.Empty(t, alias)
	assert.Equal(t, []string{"-id", "x"}, rest)
}
