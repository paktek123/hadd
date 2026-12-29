// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observing

import (
	"context"
	"testing"
)

// TestSetRecorded makes s treat every session as recorded or not, since no
// target accepts session recording yet.
func TestSetRecorded(t testing.TB, s *Service, recorded bool) {
	t.Helper()
	s.recorded = func(context.Context, string) (bool, error) { return recorded, nil }
}
