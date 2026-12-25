// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import "slices"

// sessionFacts is what the worker knows about a session when it decides which
// delivered rules apply.
type sessionFacts struct {
	targetID                        string
	scopeIDs, roleIDs, principalIDs []string
}

// selectorsUndecidable reports whether a rule's selectors do not match on what
// is known, but might match on something the worker was not told. Compiling
// such a rule would drop it silently, so the caller must refuse the set.
func selectorsUndecidable(allTargets bool, targetIDs, scopeIDs, roleIDs, principalIDs []string, f sessionFacts) bool {
	if allTargets || (f.targetID != "" && slices.Contains(targetIDs, f.targetID)) {
		return false
	}
	overlaps := func(want, have []string) bool {
		return slices.ContainsFunc(want, func(w string) bool { return w != "" && slices.Contains(have, w) })
	}
	if overlaps(scopeIDs, f.scopeIDs) || overlaps(roleIDs, f.roleIDs) || overlaps(principalIDs, f.principalIDs) {
		return false
	}
	unknown := func(want, have []string) bool { return len(want) > 0 && len(have) == 0 }
	return unknown(scopeIDs, f.scopeIDs) || unknown(roleIDs, f.roleIDs) || unknown(principalIDs, f.principalIDs)
}
