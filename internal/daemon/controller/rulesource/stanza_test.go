// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"testing"

	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStanzaSources(t *testing.T) {
	t.Parallel()
	mask := MaskingStanza{Id: "m1", Detector: "regex", Regex: "CANARY[0-9]+", AppliesTo: StanzaSelectors{TargetIds: []string{"tssh_1"}}}
	guard := GuardrailStanza{Id: "g1", Match: "prefix", Pattern: "rm -rf", Action: "deny", AppliesTo: StanzaSelectors{AllTargets: true}}

	h, err := NewHolder(WireCompiler)
	require.NoError(t, err)
	ms, msel, err := MaskingSource([]MaskingStanza{mask}, "all-targets")
	require.NoError(t, err)
	gs, _, err := GuardrailSource([]GuardrailStanza{guard}, nil)
	require.NoError(t, err)
	require.NoError(t, h.Reload(map[services.SessionRuleSet_Kind][]byte{
		services.SessionRuleSet_KIND_MASKING:    ms,
		services.SessionRuleSet_KIND_GUARDRAILS: gs,
	}))
	assert.True(t, msel.Matches("tssh_1"))

	bad := mask
	bad.Regex = "CANARY("
	for name, stanzas := range map[string][]MaskingStanza{
		"none":                              nil,
		"no id":                             {{Detector: "email"}},
		"bad regex":                         {bad},
		"bad regex on an unselected target": {mask, {Id: "m2", Detector: "regex", Regex: "CANARY("}},
		"duplicate id":                      {mask, mask},
		"unknown detector":                  {{Id: "m1", Detector: "CANARY"}},
	} {
		t.Run(name, func(t *testing.T) {
			b, _, err := MaskingSource(stanzas, nil)
			require.Error(t, err)
			assert.Nil(t, b)
			assert.NotContains(t, err.Error(), "CANARY")
		})
	}

	badGuard := guard
	badGuard.Action = "CANARY"
	for _, stanzas := range [][]GuardrailStanza{nil, {badGuard}, {guard, guard}} {
		b, _, err := GuardrailSource(stanzas, nil)
		require.Error(t, err)
		assert.Nil(t, b)
		assert.NotContains(t, err.Error(), "CANARY")
	}
}
