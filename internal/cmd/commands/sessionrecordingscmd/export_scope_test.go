// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionrecordingscmd

import (
	"testing"

	"github.com/paktek123/hadd/api"
	"github.com/paktek123/hadd/api/sessionrecordings"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
)

// A response without a scope must not panic the CLI.
func TestExportTablesWithoutScope(t *testing.T) {
	c := &ExportCommand{Command: &base.Command{}}
	c.FlagRecursive = true
	item := &sessionrecordings.Export{Id: "sre_1234567890"}
	assert.NotPanics(t, func() {
		c.printItemTable(item, &api.Response{})
		c.printListTable([]*sessionrecordings.Export{item})
	})
}
