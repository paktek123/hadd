// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"testing"

	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
)

func TestMaskingSetHash(t *testing.T) {
	guard := &services.SessionRuleSet{Kind: services.SessionRuleSet_KIND_GUARDRAILS, SetHash: "guard"}
	mask := &services.SessionRuleSet{Kind: services.SessionRuleSet_KIND_MASKING, SetHash: "mask"}
	assert.Empty(t, maskingSetHash(nil))
	assert.Empty(t, maskingSetHash(&services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{guard}}))
	assert.Equal(t, "mask", maskingSetHash(&services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{guard, mask}}))
}
