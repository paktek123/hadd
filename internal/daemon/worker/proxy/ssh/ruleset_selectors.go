// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import "github.com/paktek123/hadd/internal/daemon/worker/proxy/rulesets"

// sessionFacts is what the worker knows about a session when it decides which
// delivered rules apply.
type sessionFacts struct {
	targetID                        string
	scopeIDs, roleIDs, principalIDs []string
}

// selectorsUndecidable is rulesets.SelectorsUndecidable for an ssh session.
func selectorsUndecidable(allTargets bool, targetIDs, scopeIDs, roleIDs, principalIDs []string, f sessionFacts) bool {
	return rulesets.SelectorsUndecidable(allTargets, targetIDs, scopeIDs, roleIDs, principalIDs, rulesets.SessionFacts{
		TargetID: f.targetID, ScopeIDs: f.scopeIDs, RoleIDs: f.roleIDs, PrincipalIDs: f.principalIDs,
	})
}
