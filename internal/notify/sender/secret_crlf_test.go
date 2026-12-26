// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultSecretResolver_LineEndings(t *testing.T) {
	for in, want := range map[string]string{
		"dummy\r\n": "dummy",
		"dummy\n":   "dummy",
		"dummy":     "dummy",
		"dummy\r":   "dummy\r",
		"dummy\n\n": "dummy\n",
	} {
		p := filepath.Join(t.TempDir(), "s")
		require.NoError(t, os.WriteFile(p, []byte(in), 0o600))
		got, err := DefaultSecretResolver("file://" + p)
		require.NoError(t, err)
		assert.Equal(t, want, string(got), "%q", in)
	}
}
