// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package vaultversions holds the list of HashiCorp Vault releases that CI
// tests hadd against. A version may be listed only after CI has passed the
// Vault credential tests against it.
package vaultversions

import (
	_ "embed"
	"strings"
)

//go:embed versions.txt
var list string

// Supported returns the tested Vault releases in the order of versions.txt.
// Blank lines and lines starting with # are skipped.
func Supported() []string {
	var out []string
	for line := range strings.SplitSeq(list, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}
