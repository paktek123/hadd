// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package perms

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/types/action"
	"github.com/paktek123/hadd/internal/types/resource"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExplicitOnlyActions(t *testing.T) {
	ctx := context.Background()
	for grant, want := range map[string]bool{
		"ids=*;type=*;actions=*":                  false,
		"ids=*;type=account;actions=*":            false,
		"ids=acctpw_1234567890;actions=*":         false,
		"ids=*;type=account;actions=reset-mfa":    true,
		"ids=acctpw_1234567890;actions=reset-mfa": true,
	} {
		g, err := Parse(ctx, GrantTuple{RoleScopeId: "global", GrantScopeId: "global", Grant: grant})
		require.NoError(t, err, grant)
		res := Resource{ScopeId: "global", Id: "acctpw_1234567890", Type: resource.Account, ParentScopeId: ""}
		acl := NewACL(g)
		assert.Equal(t, want, acl.Allowed(res, action.ResetMfa, "u_1234567890").Authorized, grant)
	}
}
