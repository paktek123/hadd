// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package action

import "github.com/paktek123/hadd/internal/types/resource"

var (
	// GuardrailRuleIdActions are the actions that can be granted on an
	// individual stored guardrail rule.
	GuardrailRuleIdActions = NewActionSet(Read, Update, Delete)

	// GuardrailRuleCollectionActions are the actions that can be granted on the
	// guardrail rule collection.
	GuardrailRuleCollectionActions = NewActionSet(Create, List)
)

func init() {
	RegisterResource(resource.GuardrailRule, GuardrailRuleIdActions, GuardrailRuleCollectionActions)
}
