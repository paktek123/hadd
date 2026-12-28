// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package database

import (
	"fmt"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/internal/cmd/base"
)

// printSkipped says which initial resources were not created. With any format
// but the table one, standard output holds only the result, so nothing is
// printed.
func printSkipped(ui cli.Ui, what, reason string) {
	if base.Format(ui) != "table" {
		return
	}
	ui.Info(fmt.Sprintf("Skipping creation of %s: %s", what, reason))
}
