// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package deploy_test checks the deployment files.
package deploy_test

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The chart is released with hadd, so its version follows version/VERSION.
func TestChartVersionMatchesRelease(t *testing.T) {
	t.Parallel()
	release, err := os.ReadFile("../../../version/VERSION")
	require.NoError(t, err)
	chart, err := os.ReadFile("../../../deploy/helm/hadd/Chart.yaml")
	require.NoError(t, err)

	want := strings.TrimSpace(string(release))
	lines := strings.Split(string(chart), "\n")
	const fix = "run scripts/sync-chart-version.sh"
	assert.Contains(t, lines, "version: "+want, fix)
	assert.Contains(t, lines, `appVersion: "`+want+`"`, fix)
}
