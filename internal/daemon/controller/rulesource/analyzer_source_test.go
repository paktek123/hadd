// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"testing"

	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnalyzerSource(t *testing.T) {
	rule := func(id string, all bool, targets ...string) AnalyzerStanza {
		return AnalyzerStanza{Id: id, AllTargets: all, TargetIds: targets, AllStatements: true, Low: "allow", Medium: "warn", High: "block"}
	}
	h, err := NewHolder(WireCompiler)
	require.NoError(t, err)
	load := func(stanzas ...AnalyzerStanza) {
		t.Helper()
		src, sel, err := AnalyzerSource(stanzas)
		require.NoError(t, err)
		require.NoError(t, h.Reload(
			map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_ANALYZER: src},
			WithRequiredFor(services.SessionRuleSet_KIND_ANALYZER, sel),
		))
	}

	load(rule("a", false, "tssh_1"), rule("b", false, "tssh_2"))
	for _, id := range []string{"tssh_1", "tssh_2"} {
		assert.Len(t, h.View().RequiredKinds(id), 1, id)
	}
	assert.Empty(t, h.View().RequiredKinds("tssh_3"))

	load(rule("a", true))
	assert.Len(t, h.View().RequiredKinds("tssh_3"), 1)

	_, _, err = AnalyzerSource(nil)
	assert.Error(t, err)
}
