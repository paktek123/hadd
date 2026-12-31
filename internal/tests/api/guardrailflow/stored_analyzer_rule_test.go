// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package guardrailflow_test

import (
	"testing"

	"github.com/paktek123/hadd/internal/aianalyzer"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller/rulesource"
	sshproxy "github.com/paktek123/hadd/internal/daemon/worker/proxy/ssh"
	"github.com/paktek123/hadd/internal/db"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// storeAnalyzerRule inserts a rule that blocks what the model rates medium or
// high among the "drop" commands of the target. No API writes one yet.
func storeAnalyzerRule(t *testing.T, e env) {
	t.Helper()
	_, err := db.New(e.db).Exec(t.Context(), `insert into analyzer_rule
  (public_id, scope_id, target_ids, triggers, low_action, medium_action, high_action, enabled)
  values ('alr_1234567890', 'p_1234567890', array[?], '{drop}', 'allow', 'block', 'block', true)`,
		[]any{e.target.Item.Id})
	require.NoError(t, err)
}

func TestStoredAnalyzerRule(t *testing.T) {
	model := &shiftingModel{drop: aianalyzer.LevelMedium}
	install := func() { sshproxy.InstallAnalyzer(model, discardAnalyzerEvents{}) }
	// A worker with a model, although no rule is configured.
	withModel := func(on bool) func(*config.Config, *config.Config) {
		return func(c, w *config.Config) {
			c.Controller.AnalyzerApiRules = on
			w.AnalyzerModel = &config.AnalyzerModel{ApiKey: "test-key"}
		}
	}
	t.Cleanup(func() { sshproxy.InstallAnalyzer(nil, nil) })

	t.Run("applies to the sessions created after it", func(t *testing.T) {
		e := start(t, nil, install, withModel(true))
		storeAnalyzerRule(t, e)
		run := e.connect()
		require.NoError(t, run("uptime"))
		require.Error(t, run("drop cache"))
		assert.Equal(t, []string{"uptime"}, e.server.commands())
	})

	t.Run("tightens a configured rule", func(t *testing.T) {
		e := start(t, &config.RuleSetsConfig{Analyzer: []rulesource.AnalyzerStanza{{
			Id: "warn-restart", AllTargets: true, Triggers: []string{"restart"},
			Low: "allow", Medium: "warn", High: "warn",
		}}}, install, withModel(true))
		storeAnalyzerRule(t, e)
		run := e.connect()
		require.NoError(t, run("restart app"))
		require.Error(t, run("drop cache"))
		assert.Equal(t, []string{"restart app"}, e.server.commands())
	})

	t.Run("setting off refuses the target", func(t *testing.T) {
		e := start(t, nil, install, withModel(false))
		storeAnalyzerRule(t, e)
		// A session created after the rule runs nothing.
		require.Error(t, e.try("uptime"))
		assert.Empty(t, e.server.commands())
	})
}
