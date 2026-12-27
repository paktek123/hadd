// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimresource

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/scim/scimgroup"
	"github.com/paktek123/hadd/internal/scim/scimuser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUser(t *testing.T) {
	m := Meta{Id: "u_1", BaseURL: "https://hadd.example.com/scim/v2/s1", Created: time.Unix(0, 0)}
	u, err := NewUser(m, scimuser.User{UserName: "a", Email: "a@example.com"})
	require.NoError(t, err)
	w := httptest.NewRecorder()
	Write(w, 201, u)
	assert.Equal(t, m.BaseURL+"/Users/u_1", w.Header().Get("Location"))
	assert.JSONEq(t, `{"schemas":["`+scimuser.Schema+`"],"id":"u_1","userName":"a","active":false,
		"emails":[{"value":"a@example.com","primary":true}],
		"meta":{"resourceType":"User","created":"1970-01-01T00:00:00Z","location":"`+m.BaseURL+`/Users/u_1"}}`, w.Body.String())
}

func TestGroup(t *testing.T) {
	m := Meta{Id: "g_1", BaseURL: "https://hadd.example.com/s"}
	g, err := NewGroup(m, scimgroup.Group{DisplayName: "ops"})
	require.NoError(t, err)
	w := httptest.NewRecorder()
	Write(w, 200, g)
	assert.Empty(t, w.Header().Get("Location"))
	assert.Contains(t, w.Body.String(), `"members":[]`)
	g, err = NewGroup(m, scimgroup.Group{DisplayName: "ops", MemberIds: []string{"u/1"}})
	require.NoError(t, err)
	assert.Equal(t, "https://hadd.example.com/s/Users/u%2F1", g.Members[0].Ref)
}

func TestInvalid(t *testing.T) {
	for _, m := range []Meta{
		{BaseURL: "https://a"}, {Id: "u"}, {Id: "u", BaseURL: "http://a"}, {Id: "u", BaseURL: "https://a/"},
	} {
		_, err := NewUser(m, scimuser.User{})
		assert.ErrorIs(t, err, ErrInvalid)
		_, err = NewGroup(m, scimgroup.Group{})
		assert.ErrorIs(t, err, ErrInvalid)
	}
}
