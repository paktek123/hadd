// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targetscmd

import (
	"testing"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
)

// An alias written after the flags must not be dropped silently.
func TestArgumentAfterFlagsRefused(t *testing.T) {
	ui := cli.NewMockUi()
	c := &Command{Command: base.NewCommand(ui), Func: "read"}
	assert.Equal(t, base.CommandUserError, c.Run([]string{"-id", "ttcp_1234567890", "prod.alias"}))
	assert.Contains(t, ui.ErrorWriter.String(), "Unexpected arguments")
}
