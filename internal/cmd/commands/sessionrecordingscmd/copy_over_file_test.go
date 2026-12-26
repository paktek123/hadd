// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionrecordingscmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The old bytes stay until commit, which replaces them and removes the
// temporary file. Called directly: a read-only directory does not stop root.
func TestCopyOverFile(t *testing.T) {
	target := filepath.Join(t.TempDir(), "rec.cast")
	require.NoError(t, os.WriteFile(target, []byte("old contents"), 0o640))

	f, commit, ok, err := copyOverFile(target)
	require.NoError(t, err)
	require.True(t, ok)
	_, err = f.WriteString("new")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	got, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, "old contents", string(got))

	require.NoError(t, commit())
	got, err = os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, "new", string(got))
	_, err = os.Stat(f.Name())
	assert.True(t, os.IsNotExist(err))

	_, _, _, err = copyOverFile(filepath.Join(t.TempDir(), "absent"))
	assert.Error(t, err)
}
