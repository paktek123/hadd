// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNewRefusesGrantsThatCanHideText(t *testing.T) {
	for name, g := range map[string]string{
		"ansi escape":   "ids=ttcp_x\x1b[1A\x1b[2K;type=target;actions=authorize-session",
		"newline":       "ids=ttcp_1;\nactions=authorize-session",
		"bidi override": "ids=ttcp_\u202e1;actions=authorize-session",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := New(fakeClock{t0}, "ar_1", "u_req", "p_1", []string{g}, "why", time.Hour)
			require.ErrorIs(t, err, ErrInvalidInput)
		})
	}
}
