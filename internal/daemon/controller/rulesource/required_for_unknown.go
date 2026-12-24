// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"context"
	"errors"
	"maps"
	"slices"
)

// ErrTargetLookup is returned by UnknownCount when a target id could not be
// checked. It never carries an id or the lookup error.
var ErrTargetLookup = errors.New("rulesource: required_for target ids could not be checked")

// TargetExistsFn reports whether a target with id exists.
type TargetExistsFn func(ctx context.Context, id string) (bool, error)

// UnknownCount returns how many target ids listed in the selector do not name
// an existing target. A load or reload reports the count, not the ids, so that
// an operator notices a typo that would leave a target unprotected. It is zero
// for "all-targets" and for an unset selector. A missing or failing lookup is
// an error, never a count of zero. Configuration does not call it yet (#411).
func (r RequiredFor) UnknownCount(ctx context.Context, exists TargetExistsFn) (int, error) {
	if r.all || len(r.ids) == 0 {
		return 0, nil
	}
	if exists == nil {
		return 0, ErrTargetLookup
	}
	unknown := 0
	// Sorted, so that lookups happen in the same order on every load.
	for _, id := range slices.Sorted(maps.Keys(r.ids)) {
		if ctx.Err() != nil {
			return 0, ErrTargetLookup
		}
		ok, err := exists(ctx, id)
		if err != nil {
			return 0, ErrTargetLookup
		}
		if !ok {
			unknown++
		}
	}
	return unknown, nil
}
