// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sessionrecordingscmd

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A stream that breaks while Run is writing must leave the existing output file
// as it was and no temporary file behind.
func TestDownloadRun_FailedStreamKeepsExistingFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Promise more than is sent, so the client sees a cut-off body.
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte("part"))
	}))
	defer srv.Close()
	t.Setenv("FAKE_DOWNLOAD_TOKEN", "at_1234567890_abcdefghijklmnopqrstuvwxyz")

	dir := t.TempDir()
	p := filepath.Join(dir, "old.cast")
	require.NoError(t, os.WriteFile(p, []byte("old"), 0o600))

	ui := cli.NewMockUi()
	cmd := &DownloadCommand{Command: base.NewCommand(ui)}
	code := cmd.Run([]string{
		"-id", "sr_1234567890", "-o", p,
		"-addr", srv.URL, "-token", "env://FAKE_DOWNLOAD_TOKEN",
	})

	assert.Equal(t, base.CommandCliError, code)
	assert.Contains(t, ui.ErrorWriter.String(), "Error reading download stream")
	got, err := os.ReadFile(p)
	require.NoError(t, err)
	assert.Equal(t, "old", string(got))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1)
}
