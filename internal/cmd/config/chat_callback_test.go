// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/paktek123/hadd/internal/notify/callback/identity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const chatTestUser = `
  user {
    workspace = "11111111-1111-1111-1111-111111111111"
    chat_user = "22222222-2222-2222-2222-222222222222"
    user_id   = "u_1234567890"
  }`

const chatTestBase = `
access_requests {
  enabled = true
  max_ttl = "1h"
}
notifier "reviewers" {
  type   = "teams"
  url    = "https://teams.example.com/hook"
  secret = "env://TEAMS_SECRET"
}
`

const chatTestBlock = `
chat_callback "reviewers" {
  provider = "teams"
  notifier = "reviewers"
  secret   = "env://CANARY_TOKEN"` + chatTestUser + `
}
`

func TestParseChatCallback(t *testing.T) {
	c, err := Parse(chatTestBase + chatTestBlock)
	require.NoError(t, err)
	require.Len(t, c.ChatCallbacks, 1)
	got := c.ChatCallbacks[0]
	assert.Equal(t, "reviewers", got.Name)
	assert.Equal(t, identity.Teams, got.Provider)
	assert.Equal(t, "env://CANARY_TOKEN", got.SecretRef)
	require.Len(t, got.Users, 1)
	assert.Equal(t, "u_1234567890", got.Users[0].UserID)
	assert.NotContains(t, fmt.Sprintf("%v %+v %#v", got, c.ChatCallbacks, got), "CANARY")

	replace := func(old, new string) string {
		out := strings.Replace(chatTestBlock, old, new, 1)
		require.NotEqual(t, chatTestBlock, out)
		return chatTestBase + out
	}
	bad := map[string]string{
		"provider of another notifier": replace(`"teams"`, `"slack"`),
		"unknown provider":             replace(`"teams"`, `"irc"`),
		"inline secret":                replace("env://CANARY_TOKEN", "CANARY"),
		"relative file":                replace("env://CANARY_TOKEN", "file://CANARY"),
		"unknown notifier":             replace(`notifier = "reviewers"`, `notifier = "other"`),
		"unknown key":                  replace("provider =", "skip_verify = true\n  provider ="),
		"repeated key":                 replace("provider =", `provider = "teams"`+"\n  provider ="),
		"no users":                     replace(chatTestUser, ""),
		"unknown user key":             replace("user_id   =", "email = \"a@example.com\"\n    user_id   ="),
		"reserved user":                replace("u_1234567890", "u_recovery"),
		"same user twice":              replace(chatTestUser, chatTestUser+chatTestUser),
		"two on a notifier":            chatTestBase + chatTestBlock + strings.Replace(chatTestBlock, `chat_callback "reviewers"`, `chat_callback "second"`, 1),
		"duplicate name":               chatTestBase + chatTestBlock + chatTestBlock,
		"no requested events": strings.Replace(chatTestBase, `type   = "teams"`, `type   = "teams"
  events = ["approved"]`, 1) + chatTestBlock,
		"not a teams notifier": strings.Replace(chatTestBase, `type   = "teams"`, `type   = "slack"`, 1) + chatTestBlock,
		"nested":               chatTestBase + "controller {\n name = \"c\"\n" + chatTestBlock + "}\n",
	}
	for name, src := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(src)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "CANARY")
		})
	}
}

func TestParseSlackChatCallback(t *testing.T) {
	c, err := Parse(strings.Replace(chatTestBase, `type   = "teams"`, `type   = "slack"`, 1) + `
chat_callback "reviewers" {
  provider = "slack"
  notifier = "reviewers"
  secret   = "env://SIGNING"
  user {
    workspace = "T0123456789"
    chat_user = "U0123456789"
    user_id   = "u_1234567890"
  }
}
`)
	require.NoError(t, err)
	require.Len(t, c.ChatCallbacks, 1)
	assert.Equal(t, identity.Slack, c.ChatCallbacks[0].Provider)
}
