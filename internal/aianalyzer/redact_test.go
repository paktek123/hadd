// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aianalyzer

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		"select * from t1 where name = 'alice' and age > 42": "select * from t1 where name = ? and age > ?",
		`update t set a = "x", b = 'it''s'`:                  "update t set a = ?, b = ?",
		"select 'unterminated secret":                        "select ?",
		"export KEY=AKIAIOSFODNN7EXAMPLE":                    "export KEY=?",
		"mail bob@example.com now":                           "mail ? now",
		"drop table users":                                   "drop table users",
		"select 0x68756e74657232, 0b101":                     "select ?, ?",
		"delete from t -- all rows":                          "delete from t -- all rows",
	} {
		got, err := Redact(in)
		require.NoError(t, err)
		assert.Equal(t, want, got, in)
	}
	_, err := Redact(strings.Repeat("a", MaxStatementBytes+1))
	assert.ErrorIs(t, err, ErrStatementTooLong)
	for _, in := range []string{
		"alter user x password $$hunter2$$",
		"select $tag$hunter2$tag$",
		`select 'a\', 'hunter2'`,
		"-- don't\nselect 'hunter2'",
		"/* ' */ select 'hunter2'",
		"select `it's`, 'hunter2'",
		"echo '-----BEGIN RSA PRIVATE KEY-----' x",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEfake",
	} {
		got, err := Redact(in)
		assert.ErrorIs(t, err, ErrStatementAmbiguous, in)
		assert.Empty(t, got, in)
	}
	_, err = Redact("\xff")
	assert.ErrorIs(t, err, ErrStatementEncoding)
}
