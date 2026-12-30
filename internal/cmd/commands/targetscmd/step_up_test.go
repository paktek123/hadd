// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targetscmd

import (
	"testing"

	"github.com/paktek123/hadd/api/targets"
	"github.com/stretchr/testify/assert"
)

func TestAddMfaMaxAge(t *testing.T) {
	for value, want := range map[string]int{"": 0, "null": 1, "900": 1, "15m": 1, "12h": 1} {
		var opts []targets.Option
		assert.NoError(t, addMfaMaxAge(value, &opts), value)
		assert.Len(t, opts, want, value)
	}
	for _, value := range []string{"0", "-1", "-5m", "500ms", "13h", "43201", "soon"} {
		var opts []targets.Option
		assert.Error(t, addMfaMaxAge(value, &opts), value)
		assert.Empty(t, opts, value)
	}
}
