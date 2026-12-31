// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rediscommand

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCheck(t *testing.T) {
	check := func(command string) (string, bool) {
		var args [][]byte
		for _, f := range strings.Fields(command) {
			args = append(args, []byte(f))
		}
		return Check(args)
	}
	for command, name := range map[string]string{
		"GET k": "get", "set k v": "set", "Client SETNAME a": "client setname",
		"ACL whoami": "acl whoami", "ACL CAT": "acl cat", "HELLO": "hello", "HELLO 2": "hello",
		"HELLO 3 setname a": "hello", "command docs": "command", "RESTORE k 0 v": "restore",
	} {
		got, ok := check(command)
		assert.True(t, ok, command)
		assert.Equal(t, name, got, command)
		assert.True(t, Known(got), command)
	}
	for _, command := range []string{
		"", "AUTH x", "RESET", "HELLO 4", "HELLO 3 AUTH u p", "HELLO SETNAME a", "ACL", "ACL LIST",
		"CONFIG GET requirepass", "EVAL s 0", "EVALSHA s 0", "FCALL f 0", "SCRIPT LOAD s", "FUNCTION LIST",
		"DEBUG SLEEP 1", "CLUSTER NODES", "PSUBSCRIBE p", "SYNC", "FLUSHALL", "FLUSHDB", "flushdb ASYNC", "\u212Aeys *", strings.Repeat("a", 100),
	} {
		name, ok := check(command)
		assert.False(t, ok, command)
		assert.True(t, Known(name), command)
	}
	for _, name := range []string{"", "auth", "client", "config", "get k"} {
		assert.False(t, Known(name), name)
	}
}
