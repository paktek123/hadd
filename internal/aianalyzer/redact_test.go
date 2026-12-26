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
		`update t set a = "x", b = 'it''s', c = 'a\'b'`:      "update t set a = ?, b = ?, c = ?",
		"select 'unterminated secret":                        "select ?",
		"export KEY=AKIAIOSFODNN7EXAMPLE":                    "export KEY=?",
		"mail bob@example.com now":                           "mail ? now",
		"drop table users":                                   "drop table users",
	} {
		got, err := Redact(in)
		require.NoError(t, err)
		assert.Equal(t, want, got, in)
	}
	_, err := Redact(strings.Repeat("a", MaxStatementBytes+1))
	assert.ErrorIs(t, err, ErrStatementTooLong)
	_, err = Redact("\xff")
	assert.ErrorIs(t, err, ErrStatementEncoding)
}
