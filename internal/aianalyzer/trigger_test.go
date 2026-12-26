// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package aianalyzer

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTrigger(t *testing.T) {
	tr, err := NewTrigger([]string{"DELETE", "drop", "user_secrets"})
	require.NoError(t, err)
	for _, s := range []string{
		"delete from t", "/* c */ DeLeTe FROM t", "with x as (select 1) delete from t",
		"select 1; drop table t", "select * from public.user_secrets", `select * from "user_secrets"`,
	} {
		assert.True(t, tr.Matches(s), s)
	}
	for _, s := range []string{"", "select 1", "select deleted_at from t", "select * from dropbox"} {
		assert.False(t, tr.Matches(s), s)
	}
	var zero Trigger
	assert.True(t, zero.Matches("select 1"))
	for _, k := range []string{"", "drop table", "a.b", "*"} {
		_, err := NewTrigger([]string{k})
		assert.ErrorIs(t, err, ErrInvalidTrigger, k)
	}
}
