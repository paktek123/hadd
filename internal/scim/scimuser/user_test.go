// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimuser

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	u, err := Parse([]byte(`{"schemas":["` + Schema + `"],"userName":"a@example.com","displayName":"A","externalId":"x1","password":"ignored",
		"emails":[{"value":"other@example.com"},{"value":"a@example.com","primary":true},{"value":"z@example.com"}]}`))
	require.NoError(t, err)
	assert.Equal(t, User{UserName: "a@example.com", DisplayName: "A", ExternalId: "x1", Email: "a@example.com", Active: true}, u)

	u, err = Parse([]byte(`{"schemas":["` + Schema + `"],"userName":"b","active":false,"emails":[{"value":"first@example.com"},{"value":"second@example.com"}]}`))
	require.NoError(t, err)
	assert.False(t, u.Active)
	assert.Equal(t, "first@example.com", u.Email)

	for _, bad := range []string{
		``, `[]`, `{"userName":"a"}`,
		`{"schemas":["` + Schema + `"]}`,
		`{"schemas":["` + Schema + `"],"userName":"  "}`,
		`{"schemas":["` + Schema + `"],"userName":"a\nb"}`,
		`{"schemas":["` + Schema + `"],"userName":"a","displayName":"` + strings.Repeat("d", 600) + `"}`,
		`{"schemas":["` + Schema + `"],"userName":"a","active":"yes"}`,
	} {
		_, err := Parse([]byte(bad))
		assert.ErrorIs(t, err, ErrInvalid, bad)
	}
}
