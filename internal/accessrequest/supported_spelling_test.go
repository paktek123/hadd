// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A grant the audit log would print as "not-shown" is refused.
func TestCheckSupportedRefusesUnloggableSpelling(t *testing.T) {
	for _, g := range []string{
		"ids=*;type=Target;actions=authorize-session",
		"ids=ttcp_1234567890;type=target;actions=authorize-session,authorize-session",
		"ids=ttcp_1234567890;type=target;actions=Authorize-Session",
		"ids=ttcp_1234567890 ;type=target;actions=authorize-session",
	} {
		assert.ErrorIs(t, checkSupported("p_1234567890", []string{g}), ErrUnsupported, g)
	}
	assert.NoError(t, checkSupported("p_1234567890", []string{"ids=ttcp_1234567890;type=target;actions=authorize-session"}))
}
