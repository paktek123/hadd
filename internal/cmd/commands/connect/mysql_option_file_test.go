// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package connect

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMysqlOptionFile(t *testing.T) {
	for in, want := range map[string]string{
		"test":     `"test"`,
		"a#b":      `"a#b"`,
		`a\nb`:     `"a\\nb"`,
		`a"b`:      `"a\"b"`,
		`a'b`:      `"a'b"`,
		" spaced ": `" spaced "`,
	} {
		got, err := mysqlOptionFile(in)
		require.NoError(t, err)
		assert.Equal(t, "[client]\npassword="+want, got)
	}
	for _, in := range []string{"test\nplugin-dir=/x", "test\r", "test\x00x"} {
		got, err := mysqlOptionFile(in)
		require.Error(t, err)
		assert.Empty(t, got)
		assert.NotContains(t, err.Error(), "test")
	}
}
