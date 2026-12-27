// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package stepup

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestCheck(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	assert.NoError(t, Check(now, time.Minute, now))
	assert.NoError(t, Check(now.Add(-time.Minute), time.Minute, now))
	for name, c := range map[string]struct {
		at  time.Time
		age time.Duration
	}{
		"stale": {now.Add(-time.Minute - 1), time.Minute}, "never": {time.Time{}, time.Minute},
		"future": {now.Add(1), time.Minute}, "zero age": {now, 0}, "negative": {now, -1}, "too long": {now, MaxAge + 1},
	} {
		assert.ErrorIs(t, Check(c.at, c.age, now), ErrRequired, name)
	}
}
