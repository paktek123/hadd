// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package common

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedactURL(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"userinfo password", "postgresql://u:sekret@host:5432/db?sslmode=disable", "postgresql://u:xxxxx@host:5432/db?sslmode=disable"},
		{"no password", "postgres://u@host/db", "postgres://u@host/db"},
		{"query passwords", "postgres://u@host/db?password=sekret&sslpassword=sekret", "postgres://u@host/db?password=xxxxx&sslpassword=xxxxx"},
		{"bad escape", "postgres://u:sekret%zz@host/db", hiddenURL},
		{"unescaped hash", "postgres://u:12#sekret@host/db", hiddenURL},
		{"unescaped slash", "postgres://u:12/sekret@host/db", hiddenURL},
		{"unescaped question mark", "postgres://u:12?sekret@host/db", hiddenURL},
		{"bad query", "postgres://u@host/db?password=sekret%zz", hiddenURL},
		{"keyword value", "host=h user=u password=sekret", hiddenURL},
		{"opaque", "postgres:u:sekret@host", hiddenURL},
		{"other scheme", "mysql://u:sekret@host/db", hiddenURL},
		{"empty", "", hiddenURL},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := RedactURL(tt.in)
			assert.Equal(t, tt.want, got)
			assert.NotContains(t, got, "sekret")
		})
	}
}

func TestCheckDSN(t *testing.T) {
	t.Parallel()
	require.NoError(t, CheckDSN("postgresql://u:sekret@host:5432/db?sslmode=disable"))
	for _, dsn := range []string{
		"postgres://u:sekret%zz@host/db",
		"postgres://u@host/db?password=sekret&sslmode=bogus",
		"host=h password=sekret port=x",
		// Options that only pgx, and not pgconn, checks.
		"postgres://u@host/db?password=sekret&default_query_exec_mode=bogus",
		"postgres://u@host/db?password=sekret&statement_cache_capacity=bogus",
		"host=h password=sekret description_cache_capacity=bogus",
	} {
		err := CheckDSN(dsn)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "sekret")

		_, err = SqlOpen("postgres", dsn)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "sekret")
	}
}
