// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scratch

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSyncTree(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "files", "a"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "files", "a", "chunk"), []byte("x"), 0o600))
	// A link is skipped, not followed.
	require.NoError(t, os.Symlink(filepath.Join(root, "missing"), filepath.Join(root, "files", "link")))
	require.NoError(t, syncTree(root))
	assert.Error(t, syncTree(filepath.Join(root, "absent")))
}
