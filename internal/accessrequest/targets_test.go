// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRequestedTargets(t *testing.T) {
	req := func(grants ...string) Request { return Request{ScopeId: "p_1234567890", Grants: grants} }
	ids, all, ok := RequestedTargets(req(
		"ids=tssh_bbbbbbbbbb,ttcp_aaaaaaaaaa;actions=authorize-session",
		"id=ttcp_aaaaaaaaaa;type=target;actions=authorize-session",
	))
	assert.True(t, ok)
	assert.False(t, all)
	assert.Equal(t, []string{"tssh_bbbbbbbbbb", "ttcp_aaaaaaaaaa"}, ids)

	ids, all, ok = RequestedTargets(req("ids=ttcp_aaaaaaaaaa;actions=authorize-session", "ids=*;type=target;actions=authorize-session"))
	assert.True(t, ok)
	assert.True(t, all)
	assert.Empty(t, ids)

	for name, r := range map[string]Request{
		"no grants":       req(),
		"other action":    req("ids=ttcp_aaaaaaaaaa;actions=read"),
		"not a target id": req("ids=prod;actions=authorize-session"),
		"one bad id":      req("ids=ttcp_aaaaaaaaaa,hst_aaaaaaaaaa;actions=authorize-session"),
		"no ids":          req("type=target;actions=authorize-session"),
		"not a project":   {ScopeId: "global", Grants: []string{"ids=*;type=target;actions=authorize-session"}},
	} {
		ids, all, ok := RequestedTargets(r)
		assert.False(t, ok, name)
		assert.False(t, all, name)
		assert.Empty(t, ids, name)
	}
}
