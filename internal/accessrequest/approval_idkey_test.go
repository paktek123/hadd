// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// "id=" and "ids=" name the same thing, so holding one covers the other.
func TestIdsKey(t *testing.T) {
	held := idsKey(normalizeGrant("ids=*;type=target;actions=authorize-session"))
	assert.Equal(t, held, idsKey(normalizeGrant("id=*;type=target;actions=authorize-session")))
	assert.NotEqual(t, held, idsKey(normalizeGrant("id=ttcp_1234567890;type=target;actions=authorize-session")))
}
