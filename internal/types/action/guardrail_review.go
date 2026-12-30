// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package action

import "github.com/paktek123/hadd/internal/types/resource"

var (
	// GuardrailReviewIdActions are the actions that can be granted on command
	// reviews. Reading a command also needs approve: it is only readable by
	// those who may approve it.
	GuardrailReviewIdActions = NewActionSet(Read, Approve, Deny)

	// GuardrailReviewCollectionActions are the actions that can be granted on
	// the collection. A list shows no command.
	GuardrailReviewCollectionActions = NewActionSet(List)
)

func init() {
	RegisterResource(resource.GuardrailReview, GuardrailReviewIdActions, GuardrailReviewCollectionActions)
}
