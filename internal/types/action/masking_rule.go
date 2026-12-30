// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package action

import "github.com/paktek123/hadd/internal/types/resource"

var (
	// MaskingRuleIdActions are the actions that can be granted on an individual
	// stored masking rule.
	MaskingRuleIdActions = NewActionSet(Read, Update, Delete)

	// MaskingRuleCollectionActions are the actions that can be granted on the
	// masking rule collection.
	MaskingRuleCollectionActions = NewActionSet(Create, List)
)

func init() {
	RegisterResource(resource.MaskingRule, MaskingRuleIdActions, MaskingRuleCollectionActions)
}
