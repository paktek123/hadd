// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbooks

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/perms"
	"github.com/paktek123/hadd/internal/types/action"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAllowed_ChildrenGrant(t *testing.T) {
	const org, project, user = "o_1234567890", "p_1234567890", "u_1234567890"
	grant, err := perms.Parse(context.Background(), perms.GrantTuple{
		RoleScopeId: org, GrantScopeId: "children", Grant: "ids=*;type=runbook;actions=read",
	}, perms.WithSkipFinalValidation(true))
	require.NoError(t, err)
	c := Caller{UserId: user, ACL: perms.NewACL(grant)}
	s := &Service{}

	assert.False(t, s.allowed(c, project, "rb_1234567890", action.Read), "unknown parent")
	c.ParentScope = func(string) string { return org }
	assert.True(t, s.allowed(c, project, "rb_1234567890", action.Read))
	c.ParentScope = func(string) string { return "o_0987654321" }
	assert.False(t, s.allowed(c, project, "rb_1234567890", action.Read), "another org")
}
