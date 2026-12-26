// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimgroup

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	const head = `{"schemas":["` + Schema + `"]`
	g, err := Parse([]byte(head + `,"displayName":"ops","externalId":"g1","members":[{"value":"u_1"},{"value":"u_2","type":"user"},{"value":"u_1"}]}`))
	require.NoError(t, err)
	assert.Equal(t, Group{DisplayName: "ops", ExternalId: "g1", MemberIds: []string{"u_1", "u_2"}}, g)
	for _, bad := range []string{
		`{"displayName":"ops"}`,
		head + `}`,
		head + `,"displayName":" "}`,
		head + `,"displayName":"a","members":[{"value":""}]}`,
		head + `,"displayName":"a","members":[{"value":"g_1","type":"Group"}]}`,
		head + `,"displayName":"` + strings.Repeat("a", 600) + `"}`,
		head + `,"displayName":"a","members":[` + strings.Repeat(`{"value":"u"},`, maxMembers) + `{"value":"u"}]}`,
	} {
		_, err := Parse([]byte(bad))
		assert.ErrorIs(t, err, ErrInvalid)
	}
}
