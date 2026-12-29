// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseRunbookRepositories(t *testing.T) {
	t.Parallel()

	got, err := Parse(`
runbook_repository "ops" {
  url         = "https://git.example.com/ops.git"
  ref         = "refs/heads/main"
  scopes      = ["p_1234567890"]
  username    = "bot"
  password    = "env://GIT_TOKEN"
  allow_cidrs = ["10.0.0.0/8"]
}`)
	require.NoError(t, err)
	assert.Equal(t, []RunbookRepository{{
		Name: "ops", URL: "https://git.example.com/ops.git", Ref: "refs/heads/main", Scopes: []string{"p_1234567890"},
		Username: "bot", PasswordRef: "env://GIT_TOKEN", AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
	}}, got.RunbookRepositories)

	const good = `url = "https://git.example.com/ops.git"
  ref = "refs/heads/main"
  scopes = ["p_1234567890"]`
	for name, body := range map[string]string{
		"no scopes":        `url = "https://git.example.com/ops.git"` + "\n" + `ref = "refs/heads/main"`,
		"no ref":           `url = "https://git.example.com/ops.git"` + "\n" + `scopes = ["global"]`,
		"short ref":        `url = "https://git.example.com/ops.git"` + "\n" + `ref = "main"` + "\n" + `scopes = ["global"]`,
		"wildcard scope":   `url = "https://git.example.com/ops.git"` + "\n" + `scopes = ["*"]`,
		"http":             `url = "http://git.example.com/ops.git"` + "\n" + `scopes = ["global"]`,
		"url credential":   `url = "https://u:p@git.example.com/ops.git"` + "\n" + `scopes = ["global"]`,
		"literal password": good + "\n" + `username = "bot"` + "\n" + `password = "hunter2hunter2"`,
		"unknown key":      good + "\n" + `skip_verify = true`,
		"bad cidr":         good + "\n" + `allow_cidrs = ["10.0.0.1"]`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(`runbook_repository "ops" {` + "\n" + body + "\n}")
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "hunter2")
			assert.NotContains(t, err.Error(), "git.example.com")
		})
	}

	_, err = Parse(`controller {
  runbook_repository "ops" {
    url = "https://git.example.com/ops.git"
  }
}`)
	require.Error(t, err)
}
