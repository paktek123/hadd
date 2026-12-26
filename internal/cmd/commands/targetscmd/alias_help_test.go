// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targetscmd

import (
	"testing"

	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
)

// Help for the commands that take a target shows the alias form.
func TestHelpShowsAliasForm(t *testing.T) {
	for _, fn := range []string{
		"add-host-sources", "remove-host-sources", "set-host-sources",
		"add-credential-sources", "remove-credential-sources", "set-credential-sources",
		"authorize-session",
	} {
		c := &Command{Command: &base.Command{}, Func: fn}
		assert.Contains(t, c.extraHelpFunc(nil), "$ hadd targets "+fn+" prod-db", fn)
	}
}
