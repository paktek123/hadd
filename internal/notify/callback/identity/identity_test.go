// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package identity

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	tenant = "0000000a-0000-0000-0000-00000000000a"
	object = "0000000b-0000-0000-0000-00000000000b"
)

func TestLookup(t *testing.T) {
	m, err := New([]Entry{
		{Slack, "T01", "U01", "u_alice1"},
		{Slack, "T02", "U01", "u_bob001"},
		{Teams, strings.ToUpper(tenant), object, "u_alice1"},
	})
	require.NoError(t, err)

	u, err := m.Lookup(Slack, "T01", "U01")
	require.NoError(t, err)
	require.Equal(t, "u_alice1", u)
	u, err = m.Lookup(Slack, "T02", "U01")
	require.NoError(t, err)
	require.Equal(t, "u_bob001", u)
	u, err = m.Lookup(Teams, tenant, strings.ToUpper(object))
	require.NoError(t, err)
	require.Equal(t, "u_alice1", u)

	for _, q := range []struct {
		p       Provider
		ws, who string
	}{
		{Slack, "T03", "U01"},
		{Slack, "T01", "U02"},
		{Slack, "T01", "u01"},
		{Teams, "T01", "U01"},
		{Slack, tenant, object},
		{"irc", "T01", "U01"},
		{Slack, "", ""},
	} {
		_, err := m.Lookup(q.p, q.ws, q.who)
		require.ErrorIs(t, err, ErrUnknown, "%+v", q)
	}
	var none *Map
	_, err = none.Lookup(Slack, "T01", "U01")
	require.ErrorIs(t, err, ErrUnknown)
}

func TestNewRefuses(t *testing.T) {
	ok := Entry{Slack, "T01", "U01", "u_alice1"}
	tests := map[string][]Entry{
		"provider":       {{"irc", "T01", "U01", "u_alice1"}},
		"workspace":      {{Slack, "", "U01", "u_alice1"}},
		"email as user":  {{Slack, "T01", "alice@example.com", "u_alice1"}},
		"hadd user":      {{Slack, "T01", "U01", "alice"}},
		"same chat user": {ok, {Slack, "T01", "U01", "u_bob001"}},
		"same hadd user": {ok, {Slack, "T01", "U02", "u_alice1"}},
		"guid case":      {{Teams, tenant, object, "u_alice1"}, {Teams, tenant, strings.ToUpper(object), "u_bob001"}},
		"too many":       make([]Entry, MaxEntries+1),
	}
	for name, entries := range tests {
		t.Run(name, func(t *testing.T) {
			m, err := New(entries)
			require.ErrorIs(t, err, ErrInvalid)
			require.Nil(t, m)
			require.NotContains(t, err.Error(), "alice")
		})
	}
}

func TestNewRefusesReservedUsers(t *testing.T) {
	for _, u := range []string{"u_anon", "u_auth", "u_recovery"} {
		m, err := New([]Entry{{Provider: Slack, Workspace: "T0001", ChatUser: "U0001", UserID: u}})
		if !errors.Is(err, ErrInvalid) || m != nil {
			t.Errorf("%s: got %v", u, err)
		}
	}
}
