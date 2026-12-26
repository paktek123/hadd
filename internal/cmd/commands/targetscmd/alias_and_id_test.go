// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targetscmd

import (
	"testing"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
)

// An alias together with -id is refused before anything is sent.
func TestAliasAndIdAreRefused(t *testing.T) {
	ui := cli.NewMockUi()
	c := &TcpCommand{Command: base.NewCommand(ui), Func: "update"}
	code := c.Run([]string{"prod-db", "-id", "ttcp_1234567890"})
	assert.Equal(t, base.CommandUserError, code)
	assert.Contains(t, ui.ErrorWriter.String(), "Cannot specify both an alias and id")
}
