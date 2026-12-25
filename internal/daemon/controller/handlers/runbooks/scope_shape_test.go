// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbooks

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestScopeIdShape(t *testing.T) {
	for _, s := range []string{"global", "p_1234567890", "o_abcdEF0123"} {
		assert.True(t, scopeIdShape.MatchString(s), s)
	}
	for _, s := range []string{"", "p_x principal_id=u_admin", "p_1234567890 version=9", "p_123", "q_1234567890", "global\n"} {
		assert.False(t, scopeIdShape.MatchString(s), "%q", s)
	}
}
