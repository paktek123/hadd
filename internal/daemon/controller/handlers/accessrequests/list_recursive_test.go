// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequests

import (
	"context"
	"errors"
	"testing"

	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/scopes"
	"github.com/paktek123/hadd/internal/accessrequest"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

type scopedActors struct {
	actorsByCtx
	scopes map[string]bool
	err    error
}

func (s scopedActors) ListScopes(ctx context.Context, _ string) (string, map[string]bool, error) {
	a, err := s.Actor(ctx, "")
	if err != nil {
		return "", nil, errUnauthenticated
	}
	return a.Id, s.scopes, s.err
}

func TestListRecursive(t *testing.T) {
	s := newTestService(t)
	for _, scopeId := range []string{"p_1", "p_2", "p_3"} {
		_, err := s.svc.Create(context.Background(), accessrequest.Actor{Id: requester.Id}, scopeId, []string{grantA}, "why", 3600e9)
		require.NoError(t, err)
	}
	list := func(actors ActorResolver, who accessrequest.Actor) ([]string, error) {
		s.actors = actors
		resp, err := s.ListAccessRequests(as(who), &pbs.ListAccessRequestsRequest{ScopeId: "global", Recursive: true})
		var got []string
		for _, it := range resp.GetItems() {
			got = append(got, it.ScopeId)
		}
		return got, err
	}

	// Scopes without the list grant are left out; in the others, approving
	// decides whether other people's requests are visible.
	got, err := list(scopedActors{scopes: map[string]bool{"p_1": true, "p_2": false}}, approver)
	require.NoError(t, err)
	assert.Equal(t, []string{"p_1"}, got)

	got, err = list(scopedActors{scopes: map[string]bool{"p_1": false, "p_3": false}}, requester)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"p_1", "p_3"}, got)

	got, err = list(scopedActors{scopes: map[string]bool{"p_1": false}}, other)
	require.NoError(t, err)
	assert.Empty(t, got)

	_, err = list(scopedActors{err: ErrNoListScopes}, other)
	assert.Equal(t, codes.PermissionDenied, code(err))
	_, err = list(scopedActors{}, other)
	assert.Equal(t, codes.PermissionDenied, code(err))
	got, err = list(scopedActors{scopes: map[string]bool{"p_1": true}, err: errors.New("db down")}, approver)
	assert.Equal(t, codes.Internal, code(err))
	assert.Empty(t, got)

	s.actors = scopedActors{scopes: map[string]bool{"p_1": true}}
	_, err = s.ListAccessRequests(context.Background(), &pbs.ListAccessRequestsRequest{ScopeId: "global", Recursive: true})
	assert.Equal(t, codes.Unauthenticated, code(err))
}

// A child of a listable scope is returned as a candidate, but is listed only
// when the ACL itself allows it.
func TestVerifiedActorResolver_ListScopesRechecksEveryCandidate(t *testing.T) {
	candidates := map[string]*scopes.ScopeInfo{
		"p_1234567890": {Id: "p_1234567890", ParentScopeId: "o_1234567890"},
		"p_0987654321": {Id: "p_0987654321", ParentScopeId: "o_1234567890"},
		"p_1111111111": {Id: "p_1111111111", ParentScopeId: "o_1234567890"},
	}
	var scopesErr error
	r := &VerifiedActorResolver{
		verify: fake(auth.VerifyResults{UserId: "u_1234567890"}),
		aclOf: aclWith(t, map[string][]string{
			"p_1234567890": {"ids=*;type=access-request;actions=list,approve"},
			"p_0987654321": {"ids=*;type=access-request;actions=list"},
			// A wildcard type never covers access requests.
			"p_1111111111": {"ids=*;type=*;actions=*"},
		}),
		scopesFor: func(context.Context, *auth.VerifyResults, string) (map[string]*scopes.ScopeInfo, error) {
			return candidates, scopesErr
		},
	}
	userId, got, err := r.ListScopes(context.Background(), "global")
	require.NoError(t, err)
	assert.Equal(t, "u_1234567890", userId)
	assert.Equal(t, map[string]bool{"p_1234567890": true, "p_0987654321": false}, got)

	scopesErr = handlers.ForbiddenError()
	_, _, err = r.ListScopes(context.Background(), "global")
	assert.ErrorIs(t, err, ErrNoListScopes)

	r.verify = fake(auth.VerifyResults{UserId: "u_anon"})
	_, _, err = r.ListScopes(context.Background(), "global")
	assert.ErrorIs(t, err, errUnauthenticated)
}
