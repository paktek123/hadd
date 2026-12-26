// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package vaultversions

import (
	"os"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	fullVersion = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	tableRow    = regexp.MustCompile("(?m)^\\| `vault` \\| (\\d+\\.\\d+\\.\\d+) \\|")
)

func TestSupported_FullVersions(t *testing.T) {
	got := Supported()
	require.NotEmpty(t, got)
	for _, v := range got {
		assert.Regexp(t, fullVersion, v)
	}
}

// The README table and versions.txt must list the same releases.
func TestSupported_ReadmeMatches(t *testing.T) {
	readme, err := os.ReadFile("../../../README.md")
	require.NoError(t, err)
	var listed []string
	for _, m := range tableRow.FindAllStringSubmatch(string(readme), -1) {
		listed = append(listed, m[1])
	}
	assert.ElementsMatch(t, Supported(), listed)
}

// The version the Vault tests start by default must be a supported one.
func TestSupported_DefaultTestVersion(t *testing.T) {
	src, err := os.ReadFile("../vault/supported.go")
	require.NoError(t, err)
	m := regexp.MustCompile(`const DefaultVaultVersion = "([^"]+)"`).FindSubmatch(src)
	require.NotNil(t, m)
	assert.Contains(t, Supported(), string(m[1]))
}
