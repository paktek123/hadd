// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbookscmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/paktek123/hadd/api/runbooks"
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
