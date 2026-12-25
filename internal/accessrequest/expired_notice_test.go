// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestExpiredNotice(t *testing.T) {
	now := time.Unix(1000, 0)
	assert.Equal(t, now, expiredNotice(Request{}, now).DecidedAt, "pending request that expired")

	approved := Request{ExpiresAt: time.Unix(900, 0)}
	assert.Equal(t, approved, expiredNotice(approved, now))
}
