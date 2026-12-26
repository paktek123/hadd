// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targetscmd

import (
	"slices"
	"testing"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/api/targets"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The template puts an alias in FlagId without -id being set on the command
// line; a scope from the environment must not then refuse it.
func TestAuthorizeSessionAliasIgnoresEnvScope(t *testing.T) {
	initFlags()
	t.Setenv("HADD_SCOPE_ID", "p_1234567890")
	orig := slices.Clone(flagsMap["authorize-session"])
	t.Cleanup(func() { flagsMap["authorize-session"] = orig })
	for name, tc := range map[string]struct {
		args []string
		ok   bool
	}{
		"alias":                  {nil, true},
		"alias and -scope-id":    {[]string{"-scope-id", "p_1234567890"}, false},
		"-id keeps env refusing": {[]string{"-id", "ttcp_1234567890"}, false},
	} {
		// Flags() appends to this global; a real process calls it for one
		// command only.
		flagsMap["authorize-session"] = []string{"id", "host-id"}
		c := &Command{Command: base.NewCommand(cli.NewMockUi()), Func: "authorize-session"}
		f := c.Flags()
		require.NoError(t, f.Parse(tc.args), name)
		if c.FlagId == "" {
			c.FlagId = "prod.alias"
		}
		var opts []targets.Option
		assert.Equal(t, tc.ok, extraFlagsHandlingFuncImpl(c, f, &opts), name)
	}
}
