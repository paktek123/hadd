// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"strings"
	"testing"

	"github.com/paktek123/hadd/api/proxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClickhouseBuildArgs(t *testing.T) {
	f := &clickhouseFlags{flagClickhouseStyle: "clickhouse-client"}
	c := &Command{flagDbname: "app", flagUsername: "typed"}

	t.Run("brokered credential", func(t *testing.T) {
		creds := proxy.Credentials{UsernamePassword: []proxy.UsernamePassword{{Username: "brokered", Password: "test-password"}}}
		args, envs, got, err := f.buildArgs(c, "1433", "127.0.0.1", "", creds)
		require.NoError(t, err)
		assert.Equal(t, []string{"--host", "127.0.0.1", "--port", "1433", "--database", "app", "--user", "brokered"}, args)
		assert.NotContains(t, strings.Join(args, " "), "test-password")
		assert.Equal(t, []string{"CLICKHOUSE_PASSWORD=test-password"}, envs)
		assert.True(t, got.UsernamePassword[0].Consumed)
	})
	t.Run("no credential uses the typed username", func(t *testing.T) {
		args, envs, _, err := f.buildArgs(c, "1433", "127.0.0.1", "", proxy.Credentials{})
		require.NoError(t, err)
		assert.Contains(t, args, "typed")
		assert.Empty(t, envs)
	})
	t.Run("unknown style", func(t *testing.T) {
		_, _, _, err := (&clickhouseFlags{flagClickhouseStyle: "other"}).buildArgs(c, "1433", "127.0.0.1", "", proxy.Credentials{})
		require.Error(t, err)
	})
}
