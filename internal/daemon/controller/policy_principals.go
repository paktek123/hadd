// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"errors"

	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/targets"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/policyhook"
)

// principalsLookup returns the group and role ids of a user.
type principalsLookup func(ctx context.Context, userId string) (groupIds, roleIds []string, err error)

// principalAuthorizer adds the user's group and role ids to the authorizer
// input, so that rules keyed on them can match.
type principalAuthorizer struct {
	next   targets.SessionAuthorizer
	lookup principalsLookup
}

func withPrincipals(next targets.SessionAuthorizer, lookup principalsLookup) targets.SessionAuthorizer {
	return principalAuthorizer{next: next, lookup: lookup}
}

// Authorize implements targets.SessionAuthorizer. If the ids cannot be read the
// request is denied: a deny rule must not be skipped for lack of its input.
func (a principalAuthorizer) Authorize(ctx context.Context, requestID string, grantsAllowed bool, in policyhook.Input) (policyhook.Decision, policyhook.Reason) {
	const op = "controller.(principalAuthorizer).Authorize"
	if grantsAllowed {
		groups, roles, err := a.lookup(ctx, in.UserID)
		if err != nil {
			// Fixed message: the underlying error is not printed.
			event.WriteSysEvent(ctx, op, "session denied: the user's groups and roles could not be read", "request_id", requestID)
			return policyhook.Deny, policyhook.ReasonError
		}
		in.GroupIDs, in.RoleIDs = groups, roles
	}
	return a.next.Authorize(ctx, requestID, grantsAllowed, in)
}

// iamPrincipals reads the ids from the IAM repository.
func iamPrincipals(repoFn common.IamRepoFactory) principalsLookup {
	return func(ctx context.Context, userId string) ([]string, []string, error) {
		if repoFn == nil {
			return nil, nil, errors.New("controller: no iam repository")
		}
		repo, err := repoFn()
		if err != nil {
			return nil, nil, err
		}
		return repo.PrincipalsForUser(ctx, userId)
	}
}
