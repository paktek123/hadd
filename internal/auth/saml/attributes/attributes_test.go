// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package attributes

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMap(t *testing.T) {
	m := Mapping{Email: "mail", FullName: "name", Groups: "groups"}
	in := map[string][]string{"mail": {" a@example.com "}, "groups": {"ops", "dev", "ops"}, "unused": {"x"}}
	got, err := Map(m, "alice", in)
	require.NoError(t, err)
	assert.Equal(t, Account{Subject: "alice", Email: "a@example.com", Groups: []string{"dev", "ops"}}, got)
	assert.Equal(t, []string{"ops", "dev", "ops"}, in["groups"], "input is not changed")
	got, err = Map(Mapping{}, "alice", in)
	require.NoError(t, err)
	assert.Equal(t, Account{Subject: "alice"}, got)

	for name, c := range map[string]struct {
		subject string
		attrs   map[string][]string
	}{
		"no subject":      {"", nil},
		"long subject":    {strings.Repeat("a", 600), nil},
		"two emails":      {"a", map[string][]string{"mail": {"a", "b"}}},
		"control in name": {"a", map[string][]string{"name": {"a\nb"}}},
		"empty group":     {"a", map[string][]string{"groups": {""}}},
		"too many groups": {"a", map[string][]string{"groups": make([]string, maxGroups+1)}},
	} {
		_, err := Map(m, c.subject, c.attrs)
		assert.ErrorIs(t, err, ErrInvalid, name)
	}
}
