// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A block that only works at the top level is refused inside another block
// instead of being ignored.
func TestParse_RefusesNestedTopLevelBlocks(t *testing.T) {
	for _, parent := range []string{"controller", "worker", "events"} {
		for _, key := range topLevelOnlyBlocks {
			_, err := Parse(parent + " {\n  " + key + " {\n  }\n}\n")
			require.Error(t, err, "%s in %s", key, parent)
			assert.Contains(t, err.Error(), key+": must be a top-level block")
		}
	}
}

// A worker tag that shares a name with a block is not a block.
func TestParse_TagNamedLikeABlock(t *testing.T) {
	_, err := Parse("worker {\n  tags {\n    notifier = [\"a\"]\n  }\n}\n")
	require.NoError(t, err)
}
