// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequests

import (
	"context"
	"testing"

	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/scopes"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/perms"
	"github.com/paktek123/hadd/internal/types/action"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An org role that grants access-request actions to its child projects works
// in those projects, and nowhere else.
func TestVerifiedActorResolver_ChildrenGrants(t *testing.T) {
	const org, project = "o_1234567890", "p_1234567890"
	g, err := perms.Parse(context.Background(), perms.GrantTuple{
		RoleScopeId: org, GrantScopeId: "children", Grant: "ids=*;type=access-request;actions=approve",
	})
	require.NoError(t, err)
	acl := perms.NewACL(g)

	for parent, want := range map[string]bool{org: true, "o_0987654321": false} {
		r := &VerifiedActorResolver{
			verify: fake(auth.VerifyResults{UserId: "u_1234567890", Scope: &scopes.ScopeInfo{Id: project, ParentScopeId: parent}}),
			aclOf:  func(*auth.VerifyResults) perms.ACL { return acl },
		}
		actor, err := r.Actor(context.Background(), project)
		require.NoError(t, err)
		assert.Equal(t, want, actor.CanApprove, parent)
		assert.Equal(t, want, r.Allowed(context.Background(), project, action.Approve), parent)
	}
}

// A verify result for another scope than the requested one gives no parent, so
// the children grant is ignored.
func TestVerifiedActorResolver_ChildrenGrants_ScopeMismatch(t *testing.T) {
	const org, project = "o_1234567890", "p_1234567890"
	g, err := perms.Parse(context.Background(), perms.GrantTuple{
		RoleScopeId: org, GrantScopeId: "children", Grant: "ids=*;type=access-request;actions=approve",
	})
	require.NoError(t, err)
	acl := perms.NewACL(g)

	r := &VerifiedActorResolver{
		verify: fake(auth.VerifyResults{UserId: "u_1234567890", Scope: &scopes.ScopeInfo{Id: "p_0987654321", ParentScopeId: org}}),
		aclOf:  func(*auth.VerifyResults) perms.ACL { return acl },
	}
	actor, err := r.Actor(context.Background(), project)
	require.NoError(t, err)
	assert.False(t, actor.CanApprove)
	assert.False(t, r.Allowed(context.Background(), project, action.Approve))
}
