// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/internal/cmd/config"
	"github.com/paktek123/hadd/internal/daemon/controller/rulesource"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/target/tcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A load publishes the sets and their selectors, a bad reload keeps them, and
// the audit events hold ids and hashes only.
func TestLoadRuleSets(t *testing.T) {
	cfg := event.TestEventerConfig(t, "TestLoadRuleSets", event.TestWithAuditSink(t))
	lock := &sync.Mutex{}
	eventer, err := event.NewEventer(hclog.New(&hclog.LoggerOptions{Mutex: lock, Name: "test"}), lock, "TestLoadRuleSets", cfg.EventerConfig)
	require.NoError(t, err)
	ctx, err := event.NewEventerContext(context.Background(), eventer)
	require.NoError(t, err)

	holder, err := rulesource.NewHolder(rulesource.WireCompiler)
	require.NoError(t, err)
	c := &Controller{ruleSetHolder: holder}
	required := func() []services.SessionRuleSet_Kind { return holder.View().RequiredKinds("tssh_1234567890") }
	parse := func(blocks string) *config.Config {
		t.Helper()
		out, err := config.Parse(`controller { name = "c" }` + "\n" + blocks)
		require.NoError(t, err)
		return out
	}
	const masking = `masking_rules {
  required_for = "all-targets"
  rule "key" {
    detector = "regex"
    regex = "canary-pattern"
    applies_to { all_targets = true }
  }
}
`
	const guard = `guardrail_rules {
  required_for = "all-targets"
  rule "no-rm" {
    match = "regexp"
    pattern = "canary-command"
    action = "deny"
    message = "canary-message"
    applies_to { all_targets = true }
  }
}
`
	// Nothing configured: nothing loaded and nothing required.
	require.NoError(t, c.ReloadRuleSets(ctx, parse("")))
	assert.Empty(t, required())

	require.NoError(t, c.ReloadRuleSets(ctx, parse(masking+guard)))
	both := []services.SessionRuleSet_Kind{services.SessionRuleSet_KIND_MASKING, services.SessionRuleSet_KIND_GUARDRAILS}
	assert.Equal(t, both, required())
	sets, err := holder.View().SessionRuleSets(both)
	require.NoError(t, err)

	// A rule that does not compile keeps the previous sets.
	bad := `guardrail_rules {
  required_for = "all-targets"
  rule "bad" {
    match = "regexp"
    pattern = "canary-("
    action = "deny"
    applies_to { all_targets = true }
  }
}
`
	err = c.ReloadRuleSets(ctx, parse(masking+bad))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "canary")
	// So does a configuration with no blocks.
	require.Error(t, c.ReloadRuleSets(ctx, parse("")))
	again, err := holder.View().SessionRuleSets(required())
	require.NoError(t, err)
	assert.Equal(t, sets.String(), again.String())

	// An analyzer rule requires the analyzer for the targets it names.
	const analyzer = `analyzer_rules "db" {
  all_targets = true
  triggers = ["drop"]
  low = "allow"
  medium = "warn"
  high = "block"
}
`
	require.NoError(t, c.ReloadRuleSets(ctx, parse(masking+analyzer)))
	assert.Equal(t, []services.SessionRuleSet_Kind{services.SessionRuleSet_KIND_MASKING, services.SessionRuleSet_KIND_ANALYZER}, required())
	// An action nothing serves refuses the reload.
	require.Error(t, c.ReloadRuleSets(ctx, parse(strings.Replace(analyzer, `"block"`, `"require_approval"`, 1))))

	// Removing one block stops requiring it.
	require.NoError(t, c.ReloadRuleSets(ctx, parse(masking)))
	assert.Equal(t, []services.SessionRuleSet_Kind{services.SessionRuleSet_KIND_MASKING}, required())

	b, err := os.ReadFile(cfg.AllEvents.Name())
	require.NoError(t, err)
	assert.Contains(t, string(b), "session_rule_sets_load actor=controller-config loaded=true")
	assert.Contains(t, string(b), "loaded=false")
	assert.Contains(t, string(b), "rules=no-rm")
	assert.Contains(t, string(b), "rules=db")
	assert.NotContains(t, string(b), "canary")
}

// A controller looks up the targets required_for names, so that the audit event
// can count the ones that do not exist.
func TestRuleSetsTargetExists(t *testing.T) {
	tc := NewTestController(t, nil)
	ctx := context.Background()

	org := iam.TestOrg(t, tc.IamRepo())
	proj := iam.TestProject(t, tc.IamRepo(), org.GetPublicId())
	target := tcp.TestTarget(ctx, t, tc.DbConn(), proj.GetPublicId(), "rule-sets")

	found, err := tc.Controller().targetExists(ctx, target.GetPublicId())
	require.NoError(t, err)
	assert.True(t, found)

	found, err = tc.Controller().targetExists(ctx, "tssh_0000000000")
	require.NoError(t, err)
	assert.False(t, found)
}
