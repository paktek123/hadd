// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbook

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStoredDefinitionRefusesInvalidDefault(t *testing.T) {
	param := func(def string) []Parameter {
		return []Parameter{{Name: "SERVICE", Type: TypeEnum, AllowedValues: []string{"web", "db"}, HasDefault: true, Default: def}}
	}
	build := func(def string) error {
		_, err := NewUnverifiedStoredDefinition("rb_1", "p_1", "restart", "", InterpreterPosixSh, param(def), TargetSelector{}, testSHA, "runbooks/restart.sh")
		return err
	}
	require.NoError(t, build("web"))
	err := build("CANARY")
	require.ErrorIs(t, err, ErrInvalidInput)
	assert.NotContains(t, err.Error(), "CANARY")
}
