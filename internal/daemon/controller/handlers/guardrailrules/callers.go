// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guardrailrules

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

var errUnauthenticated = errors.New("guardrailrules: unauthenticated")

// VerifiedCallers authenticates requests through auth.Verify.
type VerifiedCallers struct{}

var _ Callers = VerifiedCallers{}

// Caller implements Callers. Anonymous and recovery token callers are refused.
func (VerifiedCallers) Caller(ctx context.Context) (Caller, error) {
	// auth.Verify loads the grants that concern one resource type, so the
	// rule grants and the target grants are two checks. Forbidden means only
	// that the user holds no list grant.
	verify := func(typ resource.Type, opt ...auth.Option) auth.VerifyResults {
		opt = append(opt, auth.WithAnonymousUserNotAllowed(true), auth.WithRecoveryTokenNotAllowed(true))
		return auth.Verify(ctx, typ, opt...)
	}
	all := func(typ resource.Type) (auth.VerifyResults, error) {
		res := verify(typ, auth.WithScopeId(scope.Global.String()), auth.WithAction(action.List), auth.WithRecursive(true))
		if res.Error != nil && !errors.Is(res.Error, handlers.ForbiddenError()) {
			return res, errUnauthenticated
		}
		if res.UserId == "" || res.UserId == "u_anon" {
			return res, errUnauthenticated
		}
		return res, nil
	}
	res, err := all(resource.GuardrailRule)
	if err != nil {
		return Caller{}, err
	}
	userId, acl := res.UserId, res.ACL()
	parents := map[string]string{}
	parent := func(scopeId string) string {
		if scopeId == scope.Global.String() {
			return ""
		}
		if p, ok := parents[scopeId]; ok {
			return p
		}
		r := verify(resource.GuardrailRule, auth.WithScopeId(scopeId), auth.WithAction(action.List))
		if r.Scope == nil || r.Scope.Id != scopeId {
			return ""
		}
		parents[scopeId] = r.Scope.ParentScopeId
		return r.Scope.ParentScopeId
	}
	var targetACL *perms.ACL
	return Caller{
		UserId: userId,
		Allowed: func(scopeId, id string, a action.Type) bool {
			if scopeId == "" {
				return false
			}
			r := perms.Resource{ScopeId: scopeId, Id: id, Type: resource.GuardrailRule, ParentScopeId: parent(scopeId)}
			return acl.Allowed(r, a, userId).Authorized
		},
		CanConnect: func(t Target) (bool, error) {
			if targetACL == nil {
				tr, err := all(resource.Target)
				if err != nil {
					return false, err
				}
				a := tr.ACL()
				targetACL = &a
			}
			r := perms.Resource{ScopeId: t.ProjectId, Id: t.Id, Type: resource.Target, ParentScopeId: t.OrgId}
			return targetACL.Allowed(r, action.AuthorizeSession, userId).Authorized, nil
		},
	}, nil
}
