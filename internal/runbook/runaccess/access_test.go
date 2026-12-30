// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runaccess

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/runbook/approvalstore/approvaldb"
	"github.com/paktek123/hadd/internal/runbook/paramstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type deciders map[string]string // user id to the project they decide in

func (d deciders) CanDecide(_ context.Context, userID, projectID, _ string) bool {
	return d[userID] == projectID
}

type recorder struct {
	events []Event
	err    error
}

func (r *recorder) Emit(_ context.Context, e Event) error {
	if r.err == nil {
		r.events = append(r.events, e)
	}
	return r.err
}

func TestService(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	iamRepo := iam.TestRepo(t, conn, wrapper)
	_, project := iam.TestScopes(t, iamRepo)
	projectId := project.PublicId
	user := func() string { return iam.TestUser(t, iamRepo, "global").PublicId }
	requester, approver, second, other := user(), user(), user(), user()

	approvals, err := approvaldb.New(rw, rw)
	require.NoError(t, err)
	params, err := paramstore.New(rw, rw, kmsCache)
	require.NoError(t, err)
	audit := &recorder{}
	auth := deciders{approver: projectId, second: projectId, requester: projectId, other: "p_elsewhere"}
	s, err := New(rw, rw, approvals, params, auth, audit)
	require.NoError(t, err)
	_, err = New(rw, rw, approvals, params, nil, audit)
	assert.ErrorIs(t, err, ErrStore)

	values := map[string]string{"B": "CANARY-value", "A": "x"}
	request := func(id string) {
		require.NoError(t, approvals.Request(ctx, id, requester, "f", time.Hour))
		require.NoError(t, params.Put(ctx, id, projectId, values))
	}
	request("rbap_1")

	t.Run("only the requester and deciders see the values", func(t *testing.T) {
		for name, c := range map[string]struct{ user, id string }{
			"another user": {other, "rbap_1"},
			"no user":      {"", "rbap_1"},
			"no run":       {approver, "rbap_missing"},
		} {
			got, err := s.Reveal(ctx, c.user, c.id)
			assert.ErrorIs(t, err, ErrForbidden, name)
			assert.Nil(t, got, name)
			assert.ErrorIs(t, s.Decide(ctx, c.user, c.id, false), ErrForbidden, name)
		}
		assert.Empty(t, audit.events)
	})

	t.Run("approving needs a reveal, and nobody decides their own run", func(t *testing.T) {
		assert.ErrorIs(t, s.Decide(ctx, approver, "rbap_1", true), ErrNotSeen)
		assert.ErrorIs(t, s.Decide(ctx, requester, "rbap_1", true), ErrForbidden)
		assert.ErrorIs(t, s.Decide(ctx, requester, "rbap_1", false), ErrForbidden)
	})

	t.Run("nothing is shown without an audit event", func(t *testing.T) {
		audit.err = errors.New("down")
		got, err := s.Reveal(ctx, approver, "rbap_1")
		assert.ErrorIs(t, err, ErrAudit)
		assert.Nil(t, got)
		audit.err = nil
	})

	t.Run("each user sees them once, audited by name", func(t *testing.T) {
		for _, u := range []string{approver, requester, second} {
			got, err := s.Reveal(ctx, u, "rbap_1")
			require.NoError(t, err)
			assert.Equal(t, values, got)
			last := audit.events[len(audit.events)-1]
			assert.Equal(t, Event{Op: OpReveal, ApprovalID: "rbap_1", UserID: u, ProjectID: projectId, ParamNames: []string{"A", "B"}}, last)
			got, err = s.Reveal(ctx, u, "rbap_1")
			assert.ErrorIs(t, err, ErrRevealed)
			assert.Nil(t, got)
		}
	})

	t.Run("decide", func(t *testing.T) {
		audit.err = errors.New("down")
		assert.ErrorIs(t, s.Decide(ctx, approver, "rbap_1", true), ErrAudit)
		audit.err = nil
		require.NoError(t, s.Decide(ctx, approver, "rbap_1", true))
		assert.Equal(t, OpApprove, audit.events[len(audit.events)-1].Op)
		assert.ErrorIs(t, s.Decide(ctx, second, "rbap_1", false), ErrNotPending)

		request("rbap_2")
		require.NoError(t, s.Decide(ctx, approver, "rbap_2", false))
		_, err := s.Reveal(ctx, approver, "rbap_2")
		assert.ErrorIs(t, err, ErrForbidden, "a denied run keeps no values")
	})
}
