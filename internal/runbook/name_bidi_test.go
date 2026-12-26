// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbook

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestStoredDefinition_NameWithDisplayOverride(t *testing.T) {
	err := StoredDefinition{Id: "rb_1", ScopeId: "p_1", Name: "a\u202eb"}.validate()
	assert.ErrorIs(t, err, ErrInvalidInput)
	assert.ErrorContains(t, err, "name")
}
