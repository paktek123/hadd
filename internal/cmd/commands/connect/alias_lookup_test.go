// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"testing"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
)

// An alias together with another way of naming the session is refused before
// anything is sent.
func TestAliasAndOtherLookupAreRefused(t *testing.T) {
	for _, flag := range [][]string{
		{"-target-id", "ttcp_1234567890"},
		{"-target-name", "db"},
		{"-authz-token", "fake"},
	} {
		ui := cli.NewMockUi()
		c := &Command{Command: base.NewCommand(ui), Func: "connect"}
		code := c.Run(append([]string{"prod-db"}, flag...))
		assert.Equal(t, base.CommandUserError, code, flag[0])
		assert.Contains(t, ui.ErrorWriter.String(), "Cannot specify a Target alias and also other lookup parameters", flag[0])
	}
}
