// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scratch

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An incomplete recording takes no more writes, so it must not keep quota
// reserved for them.
func TestMarkIncomplete_ReleasesReservation(t *testing.T) {
	s := &Store{recs: map[string]*recording{}, quota: 100}
	s.recs["s_1"] = &recording{reserved: 60}
	s.used = 70
	require.NoError(t, s.markIncompleteLocked(t.TempDir(), s.recs["s_1"]))
	require.NoError(t, s.markIncompleteLocked(t.TempDir(), s.recs["s_1"]))
	assert.Equal(t, int64(10), s.used)
	assert.Zero(t, s.recs["s_1"].reserved)
}
