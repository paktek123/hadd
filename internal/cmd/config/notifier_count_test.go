// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
	"github.com/paktek123/hadd/internal/notify"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseNotifiersCountLimit(t *testing.T) {
	for n, ok := range map[int]bool{notify.MaxFanOutNotifiers: true, notify.MaxFanOutNotifiers + 1: false} {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "notifier \"n%d\" {\n type = \"slack\"\n url = \"https://hooks.example.com/x\"\n secret = \"env://S\"\n}\n", i)
		}
		f, err := hcl.Parse(b.String())
		require.NoError(t, err)
		_, err = parseNotifiers(f.Node.(*ast.ObjectList))
		if ok {
			assert.NoError(t, err)
		} else {
			assert.ErrorContains(t, err, "at most 32 notifier blocks")
		}
	}
}
