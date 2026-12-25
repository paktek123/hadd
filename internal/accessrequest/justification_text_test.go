// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestNewRefusesJustificationThatCannotBeStored(t *testing.T) {
	for _, j := range []string{"a\x00b", "a\xffb"} {
		_, err := New(fakeClock{time.Unix(1000, 0)}, "ar_1", "u_req", "p_1", []string{"ids=*;actions=authorize-session"}, j, time.Hour)
		assert.ErrorIs(t, err, ErrInvalidInput)
		assert.ErrorContains(t, err, "not valid text")
	}
}
