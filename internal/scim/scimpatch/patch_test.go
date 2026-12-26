// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimpatch

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func body(ops string) []byte {
	return []byte(`{"schemas":["` + Schema + `"],"Operations":[` + ops + `]}`)
}

func TestParseUser(t *testing.T) {
	c, err := ParseUser(body(`{"op":"Replace","path":"active","value":"False"}`))
	require.NoError(t, err)
	require.NotNil(t, c.Active)
	assert.False(t, *c.Active)
	assert.Nil(t, c.UserName)

	c, err = ParseUser(body(`{"op":"replace","value":{"active":true,"userName":"a","displayName":"A","externalId":"e"}},{"op":"add","path":"username","value":"b"}`))
	require.NoError(t, err)
	assert.True(t, *c.Active)
	assert.Equal(t, "b", *c.UserName)
	assert.Equal(t, "A", *c.DisplayName)
	assert.Equal(t, "e", *c.ExternalId)

	for _, bad := range []string{
		``,
		`{"op":"remove","path":"externalId"}`,
		`{"op":"replace","path":"password","value":"x"}`,
		`{"op":"replace","path":"active","value":"yes"}`,
		`{"op":"replace","path":"active","value":null}`,
		`{"op":"replace","path":"userName","value":null}`,
		`{"op":"replace","path":"userName","value":""}`,
		`{"op":"replace","path":"userName","value":"` + strings.Repeat("a", 600) + `"}`,
		`{"op":"replace","value":{}}`,
		`{"op":"replace","value":{"active":true,"Active":false}}`,
		`{"op":"replace","path":"active","value":false},{"op":"replace","path":"roles","value":"admin"}`,
	} {
		got, err := ParseUser(body(bad))
		assert.ErrorIs(t, err, ErrInvalid, bad)
		assert.Equal(t, UserChanges{}, got, bad)
	}
	for _, raw := range []string{`{}`, `[]`, `{"schemas":["x"],"Operations":[{"op":"add","path":"active","value":true}]}`, string(body(`{"op":"add","path":"active","value":true}`)) + `{}`} {
		_, err := ParseUser([]byte(raw))
		assert.ErrorIs(t, err, ErrInvalid, raw)
	}
}
