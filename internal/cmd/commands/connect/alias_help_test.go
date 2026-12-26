// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"testing"

	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
)

// The help of every connect command shows the alias form next to the id form.
func TestHelpShowsAliasForm(t *testing.T) {
	for fn, want := range map[string]string{
		"connect": "$ hadd connect prod-db",
		"ssh":     "$ hadd connect ssh prod-db",
		"kube":    "$ hadd connect kube prod-db",
	} {
		c := &Command{Command: &base.Command{}, Func: fn}
		assert.Contains(t, c.Help(), want, fn)
	}
}
