// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package main

import (
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/credential/vaultversions"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewer(t *testing.T) {
	tags := strings.Join([]string{
		"v2.10.0", "v2.3.0", "v2.2.3", "v2.2.4", "v1.21.9", "v2.3.0",
		"v2.4.0-rc1", "v2.4.0+ent", "2.5.0", "v2.6", "v2.7.0 $(id)", " v2.8.0", "v99999.0.0", "",
	}, "\n")
	got, err := newer(strings.NewReader(tags), []string{"2.2.3", "1.21.4"})
	require.NoError(t, err)
	assert.Equal(t, []string{"2.2.4", "2.3.0", "2.10.0"}, got)

	got, err = newer(strings.NewReader("v2.2.3\n"), []string{"2.2.3"})
	require.NoError(t, err)
	assert.Empty(t, got)

	got, err = newer(strings.NewReader("v3.0.7\nv3.0.6\nv3.0.5\nv3.0.4\nv3.0.3\nv3.0.2\nv3.0.1\n"), []string{"2.2.3"})
	require.NoError(t, err)
	assert.Equal(t, []string{"3.0.1", "3.0.2", "3.0.3", "3.0.4", "3.0.5"}, got)
}

func TestNewerRefusesUnusableInput(t *testing.T) {
	for name, tc := range map[string]struct {
		tags   string
		tested []string
	}{
		"no tags":        {"", []string{"2.2.3"}},
		"no release tag": {"latest\n", []string{"2.2.3"}},
		"nothing tested": {"v2.3.0\n", nil},
		"bad list entry": {"v2.3.0\n", []string{"2.2"}},
	} {
		_, err := newer(strings.NewReader(tc.tags), tc.tested)
		assert.Error(t, err, name)
	}
}

func TestTestedListParses(t *testing.T) {
	_, err := newer(strings.NewReader("v0.0.1\n"), vaultversions.Supported())
	assert.NoError(t, err)
}
