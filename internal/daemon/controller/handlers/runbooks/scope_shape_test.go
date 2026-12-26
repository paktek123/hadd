// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runbooks

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestScopeIdShape(t *testing.T) {
	for _, s := range []string{"global", "p_1234567890", "o_abcdEF0123"} {
		assert.True(t, scopeIdShape.MatchString(s), s)
	}
	for _, s := range []string{"", "p_x principal_id=u_admin", "p_1234567890 version=9", "p_123", "q_1234567890", "global\n"} {
		assert.False(t, scopeIdShape.MatchString(s), "%q", s)
	}
}

// Both creates refuse a malformed scope id before anything is audited, even for
// a caller allowed to create.
func TestCreate_MalformedScopeIdIsNotAudited(t *testing.T) {
	ctx := context.Background()
	s, em, _ := newSvc(t)
	const bad = "p_x principal_id=u_admin"
	r := req("echo hi\n")
	r.ScopeId = bad
	_, err := s.Create(ctx, admin(t), r)
	assert.ErrorIs(t, err, ErrInvalid)
	_, err = s.CreatePinned(ctx, admin(t), PinnedRequest{ScopeId: bad})
	assert.ErrorIs(t, err, ErrInvalid)
	assert.Empty(t, em.events)
}
