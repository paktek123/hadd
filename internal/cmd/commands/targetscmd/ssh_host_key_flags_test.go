// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targetscmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHostKeyFlagValues(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "keys")
	require.NoError(t, os.WriteFile(file, []byte("# comment\nssh-ed25519 AAAA one\n\nssh-ed25519 BBBB two\n"), 0o600))
	empty := filepath.Join(dir, "empty")
	require.NoError(t, os.WriteFile(empty, []byte("# nothing\n"), 0o600))

	keys, clear, err := hostKeyFlagValues([]string{"ssh-rsa CCCC", "file://" + file})
	require.NoError(t, err)
	assert.False(t, clear)
	assert.Equal(t, []string{"ssh-rsa CCCC", "ssh-ed25519 AAAA one", "ssh-ed25519 BBBB two"}, keys)

	keys, clear, err = hostKeyFlagValues([]string{"null"})
	require.NoError(t, err)
	assert.True(t, clear)
	assert.Empty(t, keys)

	keys, clear, err = hostKeyFlagValues(nil)
	require.NoError(t, err)
	assert.False(t, clear)
	assert.Empty(t, keys)

	for name, in := range map[string][]string{
		"null with a key": {"null", "ssh-rsa CCCC"},
		"empty value":     {""},
		"empty file":      {"file://" + empty},
		"missing file":    {"file://" + filepath.Join(dir, "no-such-file")},
	} {
		t.Run(name, func(t *testing.T) {
			_, clear, err := hostKeyFlagValues(in)
			assert.Error(t, err)
			assert.False(t, clear)
		})
	}
}
