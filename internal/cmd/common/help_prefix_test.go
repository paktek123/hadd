// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package common

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHelpMapForkResourcePrefixes(t *testing.T) {
	t.Parallel()
	for resType, prefix := range map[string]string{"runbook": "rb_", "access request": "ar_"} {
		assert.Contains(t, HelpMap(resType)["read"](), prefix+"1234567890", resType)
	}
}
