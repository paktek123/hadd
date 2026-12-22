// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"strings"
	"testing"

	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/masking"
	"github.com/stretchr/testify/require"
)

// TestApplySessionRuleSets_SessionsAreIndependent checks that each session
// snapshots its own rule sets: applying a different set to a second session
// does not change the first session's config (Refs #497).
func TestApplySessionRuleSets_SessionsAreIndependent(t *testing.T) {
	ctx := context.Background()

	setsA, _ := maskingSets(t)
	rulesB := []masking.Rule{
		{ID: "r1", ScopeID: "global", Detector: masking.KindAWSAccessKey, Enabled: true},
		{ID: "r2", ScopeID: "global", Detector: masking.KindAWSAccessKey, Enabled: true},
	}
	encB, err := masking.EncodeRules(rulesB)
	require.NoError(t, err)
	setsB := &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{
		Kind: services.SessionRuleSet_KIND_MASKING, CompiledSet: encB,
		SetHash: masking.HashRules(rulesB), RuleIds: []string{"r1", "r2"},
	}}}

	a := SessionConfig{TargetId: "tssh_a"}
	require.NoError(t, applySessionRuleSets(ctx, &a, setsA, ""))
	require.Len(t, a.Masking.Rules, 1)

	b := SessionConfig{TargetId: "tssh_b"}
	require.NoError(t, applySessionRuleSets(ctx, &b, setsB, ""))
	require.Len(t, b.Masking.Rules, 2)

	require.Len(t, a.Masking.Rules, 1, "a later session must not change a running session")
	require.Equal(t, "tssh_a", a.Masking.Session.TargetID)
	require.Equal(t, "tssh_b", b.Masking.Session.TargetID)
}

// TestApplySessionRuleSets_RefusalCarriesNoRuleData checks the refusal error
// for a tampered set never contains the hash, the compiled bytes or rule ids.
func TestApplySessionRuleSets_RefusalCarriesNoRuleData(t *testing.T) {
	sets, _ := maskingSets(t)
	badHash := strings.Repeat("a", 64)
	sets.RuleSets[0].SetHash = badHash
	sets.RuleSets[0].RuleIds = []string{"rule-canary-1"}
	cfg := SessionConfig{TargetId: "tssh_1"}
	err := applySessionRuleSets(context.Background(), &cfg, sets, "")
	require.Error(t, err)
	msg := err.Error()
	require.NotContains(t, msg, badHash)
	require.NotContains(t, msg, string(sets.RuleSets[0].CompiledSet))
	require.NotContains(t, msg, "rule-canary-1")
	require.Nil(t, cfg.Masking)
}
