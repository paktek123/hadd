// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"path/filepath"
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
	got, err := newer(strings.NewReader(tags), []string{"2.2.3", "1.21.4"}, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"1.21.9", "2.2.4", "2.3.0", "2.10.0"}, got)

	got, err = newer(strings.NewReader("v2.2.3\n"), []string{"2.2.3"}, nil)
	require.NoError(t, err)
	assert.Empty(t, got)

	got, err = newer(strings.NewReader("v3.0.7\nv3.0.6\nv3.0.5\nv3.0.4\nv3.0.3\nv3.0.2\nv3.0.1\n"), []string{"2.2.3"}, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"3.0.1", "3.0.2", "3.0.3", "3.0.4", "3.0.5"}, got)
}

func TestNewerReportsPatchesOfTestedLines(t *testing.T) {
	tags := strings.Join([]string{
		"v2.2.3", "v1.21.4", "v1.21.5", "v1.21.6", "v1.20.9", "v1.19.6", "v1.19.5", "v1.19.7-rc1", "v1.19.8+ent",
	}, "\n")
	tested := []string{"2.2.3", "1.21.4", "1.19.5"}

	// Only the newest patch of a line, and nothing for a line that is not
	// tested.
	got, err := newer(strings.NewReader(tags), tested, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"1.19.6", "1.21.6"}, got)

	// The tested patch of a line is its highest listed one.
	got, err = newer(strings.NewReader(tags), append(tested, "1.21.6", "1.19.6"), nil)
	require.NoError(t, err)
	assert.Empty(t, got)
}

// Versions that already have an issue do not use up the bound.
func TestNewerBoundsOnlyUnfiledVersions(t *testing.T) {
	tags := "v3.0.7\nv3.0.6\nv3.0.5\nv3.0.4\nv3.0.3\nv3.0.2\nv3.0.1\n"
	got, err := newer(strings.NewReader(tags), []string{"2.2.3"}, []string{"3.0.1", "3.0.2", "3.0.3", "3.0.4", "3.0.5"})
	require.NoError(t, err)
	assert.Equal(t, []string{"3.0.6", "3.0.7"}, got)
}

func TestReadFiled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "filed")
	require.NoError(t, os.WriteFile(path, []byte("3.0.1\n3.0.2\n"), 0o600))
	got, err := readFiled([]string{path})
	require.NoError(t, err)
	assert.Equal(t, []string{"3.0.1", "3.0.2"}, got)

	got, err = readFiled(nil)
	require.NoError(t, err)
	assert.Empty(t, got)

	_, err = readFiled([]string{path + ".missing"})
	assert.Error(t, err)
	_, err = readFiled([]string{path, path})
	assert.Error(t, err)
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
		_, err := newer(strings.NewReader(tc.tags), tc.tested, nil)
		assert.Error(t, err, name)
	}
}

func TestTestedListParses(t *testing.T) {
	_, err := newer(strings.NewReader("v0.0.1\n"), vaultversions.Supported(), nil)
	assert.NoError(t, err)
}
