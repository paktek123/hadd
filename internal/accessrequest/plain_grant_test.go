// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCheckSupported_GrantForm(t *testing.T) {
	for _, g := range []string{
		"ids=ttcp_1;actions=authorize-session",
		"id=ttcp_1;type=target;actions=authorize-session",
	} {
		assert.NoError(t, checkSupported("p_1", []string{g}), g)
	}
	for _, g := range []string{
		`{"ids":["*"],"type":"target","actions":["authorize-session"]}`,
		"ids=ttcp_1;type=target;actions=authorize-session;ids=*",
		"ids=ttcp_1;id=*;actions=authorize-session",
		"ids=*;type=target;actions=authorize-session;output_fields=id",
		"ids=*;type=target;actions=authorize-session;",
	} {
		assert.ErrorIs(t, checkSupported("p_1", []string{g}), ErrUnsupported, g)
	}
}
