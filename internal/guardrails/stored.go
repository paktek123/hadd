// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guardrails

import (
	"errors"
	"slices"
)

// ErrStoredRules means the stored rules could not be read. A caller must refuse
// a session on a target that requires guardrails. The cause is not wrapped, so
// that it cannot carry rule content.
var ErrStoredRules = errors.New("guardrails: stored rules cannot be read")

// CompileWithStored compiles the rules from the controller configuration
// together with the stored rules that load returns, for one session.
//
// Stored rules only add restrictions. There is no allow action, and a stored
// rule that reuses the id of a configured rule, enabled or not, refuses the
// whole set, so nothing stored can replace or switch off a configured rule. It
// fails closed: a nil load, a load error or any invalid rule returns no set.
func CompileWithStored(configured []Rule, load func() ([]Rule, error), session SessionInfo, limits Limits) (*Compiled, error) {
	if load == nil {
		return nil, ErrStoredRules
	}
	stored, err := load()
	if err != nil {
		return nil, ErrStoredRules
	}
	ids := make(map[string]bool, len(configured))
	for _, r := range configured {
		ids[r.ID] = true
	}
	for _, r := range stored {
		if ids[r.ID] {
			return nil, invalid(r.ID, "stored rule id is already configured")
		}
	}
	return Compile(append(slices.Clone(configured), stored...), session, limits)
}
