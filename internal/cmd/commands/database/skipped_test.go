// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package database

import (
	"testing"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
)

func TestPrintSkipped(t *testing.T) {
	for format, want := range map[string]string{
		"table": "Skipping creation of initial scopes: it was asked\n",
		"json":  "",
	} {
		t.Run(format, func(t *testing.T) {
			mock := cli.NewMockUi()
			printSkipped(&base.BoundaryUI{Ui: mock, Format: format}, "initial scopes", "it was asked")
			assert.Equal(t, want, mock.OutputWriter.String())
		})
	}
}
