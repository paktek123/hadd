// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionrecordingscmd

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReplaceRegularFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "old.cast")
	require.NoError(t, os.WriteFile(p, []byte("old"), 0o640))
	read := func() string {
		b, err := os.ReadFile(p)
		require.NoError(t, err)
		return string(b)
	}

	// A failed download leaves the old file alone and no temporary file.
	f, _, ok, err := replaceRegularFile(p)
	require.NoError(t, err)
	require.True(t, ok)
	broken := io.MultiReader(strings.NewReader("part"), iotest.ErrReader(io.ErrUnexpectedEOF))
	require.Error(t, copyDownload(f, broken, true))
	assert.Equal(t, "old", read())
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1)

	f, commit, ok, err := replaceRegularFile(p)
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, copyDownload(f, strings.NewReader("new"), true))
	require.NoError(t, f.Close())
	require.NoError(t, commit())
	assert.Equal(t, "new", read())
	st, err := os.Stat(p)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), st.Mode().Perm())

	for _, other := range []string{os.DevNull, dir, filepath.Join(dir, "missing")} {
		_, _, ok, err := replaceRegularFile(other)
		require.NoError(t, err)
		assert.False(t, ok, other)
	}
}
