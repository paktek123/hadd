// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guardrailreviews

import (
	"context"
	"errors"

	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/perms"
	"github.com/paktek123/hadd/internal/types/action"
	"github.com/paktek123/hadd/internal/types/resource"
	"github.com/paktek123/hadd/internal/types/scope"
)

var errUnauthenticated = errors.New("guardrailreviews: unauthenticated")

// VerifiedCallers authenticates requests through auth.Verify.
type VerifiedCallers struct{}

var _ Callers = VerifiedCallers{}

// Caller implements Callers. Anonymous and recovery token callers are refused.
func (VerifiedCallers) Caller(ctx context.Context) (Caller, error) {
	verify := func(opt ...auth.Option) auth.VerifyResults {
		opt = append(opt, auth.WithAnonymousUserNotAllowed(true), auth.WithRecoveryTokenNotAllowed(true))
		return auth.Verify(ctx, resource.GuardrailReview, opt...)
	}
	// This loads the user's grants. Forbidden means only that there is no list
	// grant, which these actions do not use.
	res := verify(auth.WithScopeId(scope.Global.String()), auth.WithAction(action.List), auth.WithRecursive(true))
	if res.Error != nil && !errors.Is(res.Error, handlers.ForbiddenError()) {
		return Caller{}, errUnauthenticated
	}
	if res.UserId == "" || res.UserId == "u_anon" {
		return Caller{}, errUnauthenticated
	}
	userId, acl := res.UserId, res.ACL()
	return Caller{
		UserId: userId,
		Allowed: func(projectId, reviewId string, a action.Type) bool {
			r := verify(auth.WithScopeId(projectId), auth.WithAction(action.List))
			if r.Scope == nil || r.Scope.Id != projectId || r.Scope.Type != scope.Project.String() {
				return false
			}
			res := perms.Resource{ScopeId: projectId, Id: reviewId, Type: resource.GuardrailReview, ParentScopeId: r.Scope.ParentScopeId}
			return acl.Allowed(res, a, userId).Authorized
		},
	}, nil
}
