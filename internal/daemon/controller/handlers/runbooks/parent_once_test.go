// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbooks

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRememberParent(t *testing.T) {
	calls := map[string]int{}
	f := rememberParent(func(s string) string {
		calls[s]++
		if s == "p_known" {
			return "o_parent"
		}
		return ""
	})
	for range 3 {
		assert.Equal(t, "o_parent", f("p_known"))
		assert.Empty(t, f("p_unknown"))
	}
	assert.Equal(t, 1, calls["p_known"])
	assert.Equal(t, 3, calls["p_unknown"])
}
