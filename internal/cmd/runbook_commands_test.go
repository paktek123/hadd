// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package cmd

import (
	"testing"

	"github.com/mitchellh/cli"
	"github.com/stretchr/testify/assert"
)

func TestRunbookSubcommandsAreRegistered(t *testing.T) {
	ui := cli.NewMockUi()
	initCommands(ui, ui, &RunOptions{})
	for _, name := range []string{"runbooks create", "runbooks read", "runbooks list", "runbooks update", "runbooks delete", "runbooks run", "runbooks list-runs", "runbooks read-run", "runbooks approve-run", "runbooks deny-run"} {
		assert.Contains(t, Commands, name)
	}
}
