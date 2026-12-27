// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequests

import (
	"context"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/accessrequest"
	"github.com/paktek123/hadd/internal/perms"
	"github.com/paktek123/hadd/internal/types/action"
	"github.com/paktek123/hadd/internal/types/resource"
)

// UserActorResolver builds the actor for a user who presented no hadd token, as
// in a chat approval callback (docs/rfc/notifications.md). The caller must
// already have authenticated the message and taken the user id from the
// administrator's mapping; nothing here authenticates anyone.
//
// It reads the user's grants at the time of the call and judges them as
// VerifiedActorResolver does. It is a library: nothing outside tests uses it.
// Every field is required.
type UserActorResolver struct {
	// Request returns the stored access request.
	Request func(ctx context.Context, id string) (accessrequest.Request, error)
	// ActiveUser reports whether the user exists and is not deactivated.
	ActiveUser func(ctx context.Context, userId string) (bool, error)
	// ParentScope returns the parent of a scope.
	ParentScope func(ctx context.Context, scopeId string) (string, error)
	// Grants returns the user's grants at a scope, like
	// iam.(*Repository).GrantsForUser.
	Grants func(ctx context.Context, userId string, types []resource.Type, scopeId string) (perms.GrantTuples, error)
}

// Actor returns the user's authority over the request. It fails for an unknown
// or inactive user, a reserved user id, an unknown request and any lookup or
// grant parse failure.
func (r *UserActorResolver) Actor(ctx context.Context, userId, requestId string) (accessrequest.Actor, error) {
	none := accessrequest.Actor{}
	if r == nil || r.Request == nil || r.ActiveUser == nil || r.ParentScope == nil || r.Grants == nil {
		return none, errUnauthenticated
	}
	switch userId {
	case "", anonymousUserId, globals.AnyAuthenticatedUserId, globals.RecoveryUserId:
		return none, errUnauthenticated
	}
	if active, err := r.ActiveUser(ctx, userId); err != nil || !active {
		return none, errUnauthenticated
	}
	req, err := r.Request(ctx, requestId)
	if err != nil || req.ScopeId == "" {
		return none, errUnauthenticated
	}
	parentScopeId, err := r.ParentScope(ctx, req.ScopeId)
	if err != nil {
		return none, errUnauthenticated
	}
	tuples, err := r.Grants(ctx, userId, allGrantTypes(ctx), req.ScopeId)
	if err != nil {
		return none, errUnauthenticated
	}
	grants := make([]perms.Grant, 0, len(tuples))
	for _, t := range tuples {
		// No account signed in, so a grant templated on the account does not
		// expand. Any parse failure refuses the user.
		g, err := perms.Parse(ctx, t, perms.WithUserId(userId), perms.WithSkipFinalValidation(true))
		if err != nil {
			return none, errUnauthenticated
		}
		grants = append(grants, g)
	}
	acl := perms.NewACL(grants...)
	return accessrequest.Actor{
		Id: userId,
		CanApprove: acl.Allowed(perms.Resource{
			ScopeId:       req.ScopeId,
			ParentScopeId: parentScopeId,
			Id:            anyRequestId,
			Type:          resource.AccessRequest,
		}, action.Approve, userId).Authorized,
		Grants: heldGrantStrings(acl, req.ScopeId),
		Covers: func(grant string) bool {
			return coversGrant(ctx, acl, userId, req.ScopeId, parentScopeId, grant)
		},
	}, nil
}
