// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package session_recordings

import (
	"testing"

	"github.com/paktek123/hadd/internal/types/action"
	"github.com/stretchr/testify/assert"
)

func TestServedActionsFor(t *testing.T) {
	assert.True(t, servedActionsFor("ssh").HasAction(action.Download))
	for _, targetType := range []string{"rdp", ""} {
		got := servedActionsFor(targetType)
		assert.False(t, got.HasAction(action.Download), targetType)
		assert.True(t, got.HasAction(action.Read), targetType)
	}
}
