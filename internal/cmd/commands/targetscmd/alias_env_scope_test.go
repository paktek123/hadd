// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targetscmd

import (
	"testing"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An exported HADD_SCOPE_ID does not stop authorize-session with an alias or an
// id, and is not sent. A scope typed next to one is still refused.
func TestAuthorizeSessionIgnoresScopeFromEnvironment(t *testing.T) {
	t.Setenv("HADD_SCOPE_ID", "p_1234567890")
	// The generated subtype commands share one sync.Once, so set the flag
	// list here instead of relying on which test ran first.
	old := flagsMap["authorize-session"]
	flagsMap["authorize-session"] = []string{"id"}
	t.Cleanup(func() { flagsMap["authorize-session"] = old })

	for _, typed := range []bool{false, true} {
		ui := cli.NewMockUi()
		c := &Command{Command: base.NewCommand(ui), Func: "authorize-session"}
		set := base.NewFlagSets(ui)
		f := set.NewFlagSet("test")
		f.StringVar(&base.StringVar{Name: "scope-id", Target: &c.FlagScopeId, EnvVar: "HADD_SCOPE_ID"})
		var args []string
		if typed {
			args = []string{"-scope-id", "p_1234567890"}
		}
		require.NoError(t, set.Parse(args))
		c.FlagId = "ttcp_1234567890"

		var opts []targets.Option
		ok := extraFlagsHandlingFuncImpl(c, set, &opts)
		assert.Equal(t, !typed, ok, ui.ErrorWriter.String())
		if !typed {
			assert.Empty(t, opts)
		}
	}
}
