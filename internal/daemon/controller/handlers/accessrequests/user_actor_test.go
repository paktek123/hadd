// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequests

import (
	"context"
	"errors"
	"testing"

	"github.com/paktek123/hadd/internal/accessrequest"
	"github.com/paktek123/hadd/internal/perms"
	"github.com/paktek123/hadd/internal/types/resource"
	"github.com/stretchr/testify/require"
)

func userResolver(grants ...string) *UserActorResolver {
	return &UserActorResolver{
		Request: func(context.Context, string) (accessrequest.Request, error) {
			return accessrequest.Request{Id: "ar_1", ScopeId: "p_1234567890"}, nil
		},
		ActiveUser:  func(context.Context, string) (bool, error) { return true, nil },
		ParentScope: func(context.Context, string) (string, error) { return "o_1234567890", nil },
		Grants: func(_ context.Context, _ string, _ []resource.Type, scopeId string) (perms.GrantTuples, error) {
			var out perms.GrantTuples
			for _, g := range grants {
				out = append(out, perms.GrantTuple{RoleScopeId: scopeId, GrantScopeId: scopeId, Grant: g})
			}
			return out, nil
		},
	}
}

func TestUserActorResolver(t *testing.T) {
	ctx := context.Background()
	const held = "ids=ttcp_1234567890;actions=authorize-session"

	a, err := userResolver("ids=*;type=access-request;actions=approve", held).Actor(ctx, "u_1234567890", "ar_1")
	require.NoError(t, err)
	require.Equal(t, "u_1234567890", a.Id)
	require.True(t, a.CanApprove)
	require.True(t, a.Covers(held))
	require.False(t, a.Covers("ids=ttcp_0987654321;actions=authorize-session"))

	// Neither no grant nor a wildcard grant allows approval.
	for _, g := range []string{held, "ids=*;type=*;actions=*"} {
		a, err = userResolver(g).Actor(ctx, "u_1234567890", "ar_1")
		require.NoError(t, err)
		require.False(t, a.CanApprove, g)
	}
}

func TestUserActorResolverRefuses(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("canary")
	for name, change := range map[string]func(*UserActorResolver){
		"inactive": func(r *UserActorResolver) {
			r.ActiveUser = func(context.Context, string) (bool, error) { return false, nil }
		},
		"user lookup": func(r *UserActorResolver) {
			r.ActiveUser = func(context.Context, string) (bool, error) { return true, boom }
		},
		"request": func(r *UserActorResolver) {
			r.Request = func(context.Context, string) (accessrequest.Request, error) { return accessrequest.Request{}, boom }
		},
		"parent": func(r *UserActorResolver) {
			r.ParentScope = func(context.Context, string) (string, error) { return "", boom }
		},
		"grants": func(r *UserActorResolver) {
			r.Grants = func(context.Context, string, []resource.Type, string) (perms.GrantTuples, error) { return nil, boom }
		},
		"bad grant": func(r *UserActorResolver) { r.Grants = userResolver("not a grant").Grants },
		"unset":     func(r *UserActorResolver) { r.Grants = nil },
	} {
		r := userResolver("ids=*;type=access-request;actions=approve")
		change(r)
		a, err := r.Actor(ctx, "u_1234567890", "ar_1")
		require.ErrorIs(t, err, errUnauthenticated, name)
		require.NotContains(t, err.Error(), "canary")
		require.Empty(t, a.Id, name)
	}
	for _, id := range []string{"", "u_anon", "u_auth", "u_recovery"} {
		_, err := userResolver("ids=*;type=access-request;actions=approve").Actor(ctx, id, "ar_1")
		require.ErrorIs(t, err, errUnauthenticated, id)
	}
}
