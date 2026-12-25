// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbooks

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// The controller accepts only 40 hex characters, so the client refuses
// anything else before sending, with a message that names the field.
func TestCreateRefuses64CharacterCommit(t *testing.T) {
	_, err := new(Client).Create(context.Background(), &Runbook{
		ScopeId: "p_1234567890", CommitSha: strings.Repeat("a", 64), ScriptPath: "scripts/a.sh",
	})
	assert.ErrorContains(t, err, "commit_sha must be a full-length lowercase hex commit SHA")

	assert.NoError(t, validatePin(&Runbook{CommitSha: strings.Repeat("a", 40), ScriptPath: "scripts/a.sh"}))
}
