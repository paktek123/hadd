// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbookscmd

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/paktek123/hadd/api/runbooks"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeJsonFlag(t *testing.T) {
	var params []*runbooks.RunbookParameter
	require.NoError(t, decodeJsonFlag(`[{"name":"service","type":"string","required":true}]`, &params))
	require.Len(t, params, 1)
	assert.Equal(t, "service", params[0].Name)
	assert.True(t, params[0].Required)

	path := filepath.Join(t.TempDir(), "selector.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"target_ids":["tssh_1234567890"]}`+"\n"), 0o600))
	var selector *runbooks.RunbookTargetSelector
	require.NoError(t, decodeJsonFlag("file://"+path, &selector))
	assert.Equal(t, []string{"tssh_1234567890"}, selector.TargetIds)

	for name, value := range map[string]string{
		"empty": "", "null": "null", "not json": "all", "unknown field": `{"target_id":["x"]}`,
		"trailing": `{} {}`, "missing file": "file:///no/such/file",
	} {
		var s *runbooks.RunbookTargetSelector
		assert.Error(t, decodeJsonFlag(value, &s), name)
	}
}

func TestDecodeParameters(t *testing.T) {
	got, err := decodeParameters(`[{"name":"n","type":"int","min":"0","max":"5"}]`)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, int64(5), got[0].Max)
	for _, value := range []string{`[{"name":"n","type":"int","max":"5"}]`, `[null]`, `{}`} {
		_, err := decodeParameters(value)
		assert.Error(t, err, value)
	}
}

func TestPinInputFlags(t *testing.T) {
	t.Run("create sends them, with a zero bound", func(t *testing.T) {
		srv, seen := fakeRunbookServer(t, itemJSON, http.StatusOK, itemJSON)
		code, ui := runPin(t, "create", srv.URL, "-scope-id", "p_1234567890", "-commit-sha", fakeCommitSha, "-script-path", "s.sh",
			"-parameters", `[{"name":"N","type":"int","min":"0","max":"5"}]`, "-target-selector", `{"all_targets":true}`)
		require.Equal(t, base.CommandSuccess, code, ui.ErrorWriter.String())
		require.Len(t, seen(), 1)
		assert.Contains(t, seen()[0].body, `"min":"0"`)
	})
	t.Run("update replaces only the given one", func(t *testing.T) {
		current := `{"id":"rb_fake1","commit_sha":"` + fakeCommitSha + `","script_path":"s.sh","version":2,"parameters":[{"name":"KEPT","type":"bool"}]}`
		srv, seen := fakeRunbookServer(t, current, http.StatusOK, itemJSON)
		code, ui := runPin(t, "update", srv.URL, "-id", "rb_fake1", "-version", "2", "-target-selector", `{"target_ids":["tssh_1234567890"]}`)
		require.Equal(t, base.CommandSuccess, code, ui.ErrorWriter.String())
		require.Len(t, seen(), 2)
		body := seen()[1].body
		assert.Contains(t, body, "KEPT")
		assert.Contains(t, body, "tssh_1234567890")
	})
	t.Run("a bad value sends nothing", func(t *testing.T) {
		srv, seen := fakeController(t, http.StatusOK, itemJSON)
		code, _ := runPin(t, "create", srv.URL, "-scope-id", "p_1234567890", "-commit-sha", fakeCommitSha, "-script-path", "s.sh", "-target-selector", "null")
		assert.Equal(t, base.CommandUserError, code)
		assert.Empty(t, seen())
	})
}
