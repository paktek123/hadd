// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimgrouppatch

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func body(ops string) []byte {
	return []byte(`{"schemas":["` + Schema + `"],"Operations":[` + ops + `]}`)
}

func TestParse(t *testing.T) {
	got, err := Parse(body(`{"op":"Add","path":"members","value":[{"value":"u_1"}]},
		{"op":"remove","path":"members[value eq \"u_2\"]"},
		{"op":"remove","path":"members","value":[{"value":"u_3"}]},
		{"op":"replace","path":"displayName","value":"ops"},
		{"op":"replace","path":"members","value":[]},
		{"op":"remove","path":"members"}`))
	require.NoError(t, err)
	assert.Equal(t, []Change{
		{Kind: AddMembers, MemberIds: []string{"u_1"}},
		{Kind: RemoveMembers, MemberIds: []string{"u_2"}},
		{Kind: RemoveMembers, MemberIds: []string{"u_3"}},
		{Kind: Rename, Name: "ops"},
		{Kind: ReplaceMembers, MemberIds: []string{}},
		{Kind: ReplaceMembers},
	}, got)

	for _, bad := range []string{
		``,
		`{"op":"add","path":"members","value":null}`,
		`{"op":"add","path":"members","value":[{"value":""}]}`,
		`{"op":"remove","path":"members","value":[]}`,
		`{"op":"remove","path":"members","value":null}`,
		`{"op":"remove","path":"members[value eq \"a\" or value pr]"}`,
		`{"op":"remove","path":"members[value eq ]"}`,
		`{"op":"remove","path":"displayName"}`,
		`{"op":"replace","path":"displayName","value":""}`,
		`{"op":"add","value":{"members":[]}}`,
		`{"op":"add","path":"members","value":[{"value":"u"}]},{"op":"move","path":"members"}`,
	} {
		got, err := Parse(body(bad))
		assert.ErrorIs(t, err, ErrInvalid, bad)
		assert.Nil(t, got, bad)
	}
}
