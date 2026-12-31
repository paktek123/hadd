// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package action

import "github.com/paktek123/hadd/internal/types/resource"

var (
	// RunbookIdActions are the actions that can be granted on an individual
	// runbook. Execute asks for a run and Approve decides another user's run;
	// both have to be named in a grant (see internal/perms).
	RunbookIdActions = NewActionSet(Read, Update, Delete, Execute, Approve)

	// RunbookCollectionActions are the actions that can be granted on the
	// runbook collection.
	RunbookCollectionActions = NewActionSet(Create, List)
)

func init() {
	RegisterResource(resource.Runbook, RunbookIdActions, RunbookCollectionActions)
}
