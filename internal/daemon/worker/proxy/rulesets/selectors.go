// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesets

import "slices"

// SessionFacts is what the worker knows about a session when it decides which
// delivered rules apply.
type SessionFacts struct {
	TargetID                        string
	ScopeIDs, RoleIDs, PrincipalIDs []string
}

// SelectorsUndecidable reports whether a rule's selectors do not match on what
// is known, but might match on something the worker was not told. Compiling
// such a rule would drop it silently, so the caller must refuse the set.
func SelectorsUndecidable(allTargets bool, targetIDs, scopeIDs, roleIDs, principalIDs []string, f SessionFacts) bool {
	if allTargets || (f.TargetID != "" && slices.Contains(targetIDs, f.TargetID)) {
		return false
	}
	overlaps := func(want, have []string) bool {
		return slices.ContainsFunc(want, func(w string) bool { return w != "" && slices.Contains(have, w) })
	}
	if overlaps(scopeIDs, f.ScopeIDs) || overlaps(roleIDs, f.RoleIDs) || overlaps(principalIDs, f.PrincipalIDs) {
		return false
	}
	unknown := func(want, have []string) bool { return len(want) > 0 && len(have) == 0 }
	return unknown(scopeIDs, f.ScopeIDs) || unknown(roleIDs, f.RoleIDs) || unknown(principalIDs, f.PrincipalIDs)
}
