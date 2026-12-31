// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"testing"

	"github.com/paktek123/hadd/api/proxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedisBuildArgs_password(t *testing.T) {
	r := &redisFlags{flagRedisStyle: "redis-cli"}

	t.Run("none brokered prompts", func(t *testing.T) {
		args, envs, _, err := r.buildArgs(&Command{}, "6379", "127.0.0.1", "", proxy.Credentials{})
		require.NoError(t, err)
		assert.Equal(t, []string{"-h", "127.0.0.1", "-p", "6379", "--askpass"}, args)
		assert.Empty(t, envs)
	})
	t.Run("brokered is passed in the environment", func(t *testing.T) {
		creds := proxy.Credentials{Password: []proxy.Password{{Password: "test"}}}
		args, envs, _, err := r.buildArgs(&Command{}, "6379", "127.0.0.1", "", creds)
		require.NoError(t, err)
		assert.NotContains(t, args, "--askpass")
		assert.Equal(t, []string{"REDISCLI_AUTH=test"}, envs)
	})
	t.Run("a redis target is told no user and no password", func(t *testing.T) {
		c := &Command{flagUsername: "someone", sessInfo: SessionInfo{Type: "redis"}}
		args, envs, _, err := r.buildArgs(c, "6379", "127.0.0.1", "", proxy.Credentials{})
		require.NoError(t, err)
		assert.Equal(t, []string{"-h", "127.0.0.1", "-p", "6379"}, args)
		assert.Empty(t, envs)
	})
}

func TestClientArgs_redisCommandFollowsOptions(t *testing.T) {
	built := []string{"-h", "127.0.0.1", "-p", "1234"}
	command := []string{"GET", "k"}
	assert.Equal(t, []string{"-h", "127.0.0.1", "-p", "1234", "GET", "k"}, clientArgs("redis", command, built))
	assert.Equal(t, []string{"GET", "k", "-h", "127.0.0.1", "-p", "1234"}, clientArgs("postgres", command, built))
}
