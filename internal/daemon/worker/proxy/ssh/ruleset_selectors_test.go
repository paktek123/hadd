// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"testing"

	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/masking"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRuleSetSelectorsTheWorkerCannotJudge(t *testing.T) {
	ctx := context.Background()
	mask := func(sel masking.Selectors) *services.SessionRuleSets {
		rules := []masking.Rule{{ID: "r1", Detector: masking.KindEmail, AppliesTo: sel, Enabled: true}}
		b, err := masking.EncodeRules(rules)
		require.NoError(t, err)
		return &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{
			Kind: services.SessionRuleSet_KIND_MASKING, CompiledSet: b, SetHash: masking.HashRules(rules),
		}}}
	}
	guard := func(sel guardrails.Selectors) *services.SessionRuleSets {
		rules := []guardrails.Rule{{
			ID: "g1", Action: guardrails.ActionDeny, Enabled: true, Selectors: sel,
			Match: guardrails.Match{Kind: guardrails.MatchPrefix, Pattern: "rm"},
		}}
		b, err := guardrails.EncodeRules(rules)
		require.NoError(t, err)
		return &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{
			Kind: services.SessionRuleSet_KIND_GUARDRAILS, CompiledSet: b, SetHash: guardrails.HashRules(rules),
		}}}
	}

	// Selected by something the worker does not know: refuse, never drop.
	for name, sel := range map[string]masking.Selectors{
		"scope":     {ScopeIDs: []string{"p_1"}},
		"role":      {RoleIDs: []string{"r_1"}},
		"principal": {PrincipalIDs: []string{"u_1"}},
	} {
		t.Run("masking "+name, func(t *testing.T) {
			_, err := MaskingInputFromRuleSets(ctx, mask(sel), false, MaskingInput{Session: masking.SessionInfo{TargetID: "tssh_1"}})
			assert.Error(t, err)
		})
	}
	t.Run("guardrails scope", func(t *testing.T) {
		_, err := GuardrailsInputFromRuleSets(ctx, guard(guardrails.Selectors{ScopeIDs: []string{"p_1"}}), false,
			GuardrailsInput{PrincipalID: "u_1", Session: guardrails.SessionInfo{TargetID: "tssh_1"}})
		assert.Error(t, err)
	})

	t.Run("a known principal is used to select rules", func(t *testing.T) {
		in, err := GuardrailsInputFromRuleSets(ctx, guard(guardrails.Selectors{PrincipalIDs: []string{"u_1"}}), false,
			GuardrailsInput{PrincipalID: "u_1", Session: guardrails.SessionInfo{TargetID: "tssh_1"}})
		require.NoError(t, err)
		c, err := guardrails.Compile(in.Rules, in.Session, in.Limits)
		require.NoError(t, err)
		assert.Equal(t, 1, c.Len(), "the principal's rule must apply")
	})
	t.Run("a target match needs nothing else", func(t *testing.T) {
		_, err := MaskingInputFromRuleSets(ctx, mask(masking.Selectors{TargetIDs: []string{"tssh_1"}, ScopeIDs: []string{"p_1"}}), false,
			MaskingInput{Session: masking.SessionInfo{TargetID: "tssh_1"}})
		assert.NoError(t, err)
	})
}
