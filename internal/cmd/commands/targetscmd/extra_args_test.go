// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targetscmd

import (
	"testing"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
)

// An argument after the flags is refused before anything is sent.
func TestExtraArgumentIsRefused(t *testing.T) {
	ui := cli.NewMockUi()
	c := &TcpCommand{Command: base.NewCommand(ui), Func: "update"}
	code := c.Run([]string{"-id", "ttcp_1111111111", "prod-db", "-description", "x"})
	assert.Equal(t, base.CommandUserError, code)
	assert.Contains(t, ui.ErrorWriter.String(), "Unexpected argument")
}
