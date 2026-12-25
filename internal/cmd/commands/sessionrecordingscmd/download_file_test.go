// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionrecordingscmd

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/paktek123/hadd/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func assertOwnerOnly(t *testing.T, f *os.File) {
	t.Helper()
	st, err := f.Stat()
	require.NoError(t, err)
	assert.Zero(t, st.Mode().Perm()&0o077, "mode %v", st.Mode())
}

func TestCreateOutputFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "out.cast")
	f, created, err := createOutputFile(p, true)
	require.NoError(t, err)
	defer f.Close()
	assert.True(t, created)
	assertOwnerOnly(t, f)

	_, _, err = createOutputFile(p, true)
	assert.True(t, errors.Is(err, fs.ErrExist), err)

	over, created, err := createOutputFile(p, false)
	require.NoError(t, err)
	defer over.Close()
	assert.False(t, created)

	// A dangling symbolic link is not followed with no-clobber.
	link := filepath.Join(t.TempDir(), "link")
	target := filepath.Join(t.TempDir(), "target")
	require.NoError(t, os.Symlink(target, link))
	_, _, err = createOutputFile(link, true)
	assert.True(t, errors.Is(err, fs.ErrExist), err)
	assert.NoFileExists(t, target)
}

func TestCreateNextFile(t *testing.T) {
	base := filepath.Join(t.TempDir(), "sr_1234567890")
	for _, want := range []string{base + ".cast", base + ".cast.1", base + ".cast.2"} {
		f, err := createNextFile(base, api.AsciiCastMimeType)
		require.NoError(t, err)
		assert.Equal(t, want, f.Name())
		assertOwnerOnly(t, f)
		require.NoError(t, f.Close())
	}
	// A name that cannot be created returns an error instead of looping.
	_, err := createNextFile(strings.Repeat("a", 300), api.AsciiCastMimeType)
	assert.Error(t, err)
}

func TestCopyDownloadRemovesPartialFile(t *testing.T) {
	broken := func() io.Reader {
		return io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(io.ErrUnexpectedEOF))
	}
	for name, created := range map[string]bool{"created": true, "existing": false} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "out")
			f, _, err := createOutputFile(p, true)
			require.NoError(t, err)
			defer f.Close()
			require.ErrorIs(t, copyDownload(f, broken(), created), io.ErrUnexpectedEOF)
			_, err = os.Stat(p)
			assert.Equal(t, created, os.IsNotExist(err))
		})
	}
}
