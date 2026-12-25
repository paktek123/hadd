// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package policyhook

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A CRLF secret file is read without its line ending, and a secret that could
// not be sent in a header stops the startup.
func TestSecretControlCharacters(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(p, []byte("fake-secret-0123456789\r\n"), 0o600))
	got, err := ResolveSecret("file://" + p)
	require.NoError(t, err)
	assert.Equal(t, "fake-secret-0123456789", string(got))

	cfg := EngineConfig{AuthorizerID: "opa", URL: "https://pdp.example.com/x", SecretRef: "env://PDP_SECRET", Timeout: time.Second}
	for _, bad := range []string{"fake-secret-01234\n56789", "fake-secret-0123456789\r", "fake-secret-0123\x00456789"} {
		_, err := Build(cfg, BuildDeps{Emitter: nopEmitter{}, Resolve: func(string) ([]byte, error) { return []byte(bad), nil }})
		require.ErrorIs(t, err, ErrInvalidConfig)
		assert.NotContains(t, err.Error(), "fake-secret")
	}
}
