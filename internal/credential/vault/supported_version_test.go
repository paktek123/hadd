// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

//go:build linux || darwin || windows

package vault

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTestServerVersion(t *testing.T) {
	t.Setenv(testVersionEnv, "")
	assert.Equal(t, DefaultVaultVersion, testServerVersion(""))
	assert.Equal(t, "1.20.0", testServerVersion("1.20.0"))

	t.Setenv(testVersionEnv, "9.9.9")
	assert.Equal(t, "9.9.9", testServerVersion(""))
	assert.Equal(t, "1.20.0", testServerVersion("1.20.0"))
}
