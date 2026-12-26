// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package attempts

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestState(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	var s State
	for i := range MaxFailures {
		assert.True(t, s.Allowed(now), i)
		s = s.Failed(now)
	}
	assert.False(t, s.Allowed(now))
	assert.Equal(t, s, s.Succeeded(now), "success does not lift a lock")
	assert.Equal(t, s, s.Failed(now.Add(time.Minute)), "failures do not extend a lock")
	assert.True(t, s.Allowed(now.Add(LockDuration)))
	after := s.Failed(now.Add(LockDuration))
	assert.Equal(t, 1, after.Failures)

	s = State{}.Failed(now).Failed(now.Add(Window))
	assert.Equal(t, 1, s.Failures, "old failures expire")
	assert.Equal(t, State{}, s.Succeeded(now.Add(Window)))
}
