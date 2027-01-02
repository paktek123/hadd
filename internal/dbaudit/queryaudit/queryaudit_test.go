// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package queryaudit

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNew(t *testing.T) {
	t.Parallel()
	const stmt = "SELECT * FROM users WHERE token = 'CANARYSECRET'"
	r, err := New("s_1234567890", "sc_1234567890", Postgres, CommandQuery, stmt, "")
	require.NoError(t, err)
	assert.Equal(t, "select", r.Verb)
	assert.Equal(t, len(stmt), r.Bytes)
	assert.Equal(t, OutcomeOK, r.Outcome)
	b, err := json.Marshal(r)
	require.NoError(t, err)
	assert.NotContains(t, string(b), "CANARY")
	assert.NotContains(t, string(b), "users")

	r, err = New("s_1", "sc_1", MySQL, CommandExecute, "delete from t", "1064")
	require.NoError(t, err)
	assert.Equal(t, OutcomeError, r.Outcome)
	assert.Equal(t, "1064", r.ErrorCode)
}

func TestNew_Invalid(t *testing.T) {
	t.Parallel()
	for _, a := range [][6]string{
		{"", "sc_1", Postgres, CommandQuery, "", ""},
		{"s_1", "bad id", Postgres, CommandQuery, "", ""},
		{"s_1", "sc_1", "oracle", CommandQuery, "", ""},
		{"s_1", "sc_1", Postgres, "other", "", ""},
		{"s_1", "sc_1", Postgres, CommandQuery, "", "password is CANARY"},
		{"s_1", "sc_1", MySQL, CommandQuery, "", "42P01"},
	} {
		_, err := New(a[0], a[1], a[2], a[3], a[4], a[5])
		assert.ErrorIs(t, err, ErrInvalid, a)
	}
}

func TestVerb(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"  (select 1)":                "select",
		"-- note\nUPDATE t set a=1":   "update",
		"/* note */ Insert into t":    "insert",
		"# note\ndrop table t":        "other",
		"/* a /* b */ select */ drop": "other",
		"hunter2":                     "other",
		"/* unterminated":             "other",
		"-- only":                     "other",
		"selectxxxxxxxxxxxxxxxxxxx":   "other",
		"":                            "other",
	} {
		assert.Equal(t, want, verb(Postgres, in), in)
	}
	assert.Equal(t, "drop", verb(MySQL, "# note\ndrop table t"))
	assert.Equal(t, "other", verb(MySQL, "/*!50100 drop table t */ select 1"))
	assert.Equal(t, "other", verb(MySQL, "/*M!100000 drop table t */ select 1"), "MariaDB")
}

func TestNewRedisCommand(t *testing.T) {
	r, err := NewRedisCommand("s_1", "sc_1", "get", 20, "")
	require.NoError(t, err)
	assert.Equal(t, Record{SessionId: "s_1", ConnectionId: "sc_1", Protocol: Redis, Command: CommandCommand, Verb: "get", Bytes: 20, Outcome: OutcomeOK}, r)
	for code, want := range map[string]string{"WRONGTYPE": "WRONGTYPE", "SECRETTEXT": "other"} {
		r, err = NewRedisCommand("s_1", "sc_1", "get", 20, code)
		require.NoError(t, err)
		assert.Equal(t, OutcomeError, r.Outcome)
		assert.Equal(t, want, r.ErrorCode)
	}
	_, err = NewRedisCommand("s_1", "sc_1", "get secret-key", 20, "")
	assert.ErrorIs(t, err, ErrInvalid)
}

func TestNewBlocked_redis(t *testing.T) {
	r, err := NewBlocked("s_1", "sc_1", Redis, "no-del")
	require.NoError(t, err)
	assert.Equal(t, Record{SessionId: "s_1", ConnectionId: "sc_1", Protocol: Redis, Outcome: OutcomeRefused, RuleId: "no-del"}, r)
}
