// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAuditGrant(t *testing.T) {
	const canonical = "ids=ttcp_1234567890;type=target;actions=authorize-session"
	for _, g := range []string{
		canonical,
		"type=target;ids=ttcp_1234567890;actions=authorize-session",
		"actions=authorize-session;id=ttcp_1234567890;type=target",
	} {
		assert.Equal(t, canonical, auditGrant(g), g)
	}
	for _, g := range []string{
		"", "CANARY", "ids=ttcp_1;actions=read", "actions=authorize-session",
		"ids=ttcp_1;ids=ttcp_2;actions=authorize-session",
		"ids=ttcp_1;actions=authorize-session;CANARY=x",
		"ids=ttcp 1;actions=authorize-session",
		"ids=ttcp_1;type=CAN ARY;actions=authorize-session",
	} {
		assert.Equal(t, "not-shown", auditGrant(g), g)
	}
}
