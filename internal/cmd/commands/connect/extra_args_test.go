// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"testing"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
)

// An argument after the flags is refused; it would otherwise be ignored.
func TestExtraArgumentIsRefused(t *testing.T) {
	ui := cli.NewMockUi()
	c := &Command{Command: base.NewCommand(ui), Func: "connect"}
	code := c.Run([]string{"-target-id", "ttcp_1111111111", "prod-db"})
	assert.Equal(t, base.CommandUserError, code)
	assert.Contains(t, ui.ErrorWriter.String(), "Unexpected argument")
}
