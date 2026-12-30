// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package reviewaccess

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/guardrails/reviewdb"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/target/tcp"
	"github.com/paktek123/hadd/internal/types/action"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type reviewers map[string]string // user id to the project they review in

func (r reviewers) Allowed(_ context.Context, userID, projectID, _ string, _ action.Type) bool {
	return r[userID] == projectID
}

// without lacks one action.
type without action.Type

func (w without) Allowed(_ context.Context, _, _, _ string, a action.Type) bool {
	return a != action.Type(w)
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
	targetId := tcp.TestTarget(ctx, t, conn, projectId, "reviewed").GetPublicId()
	user := func() string { return iam.TestUser(t, iamRepo, "global").PublicId }
	requester, approver, other := user(), user(), user()

	reviews, err := reviewdb.New(rw, rw)
	require.NoError(t, err)
	commands, err := reviewdb.NewCommandStore(rw, rw, kmsCache)
	require.NoError(t, err)
	audit := &recorder{}
	auth := reviewers{approver: projectId, requester: projectId, other: "p_elsewhere"}
	s, err := New(rw, reviews, commands, auth, audit)
	require.NoError(t, err)
	_, err = New(rw, reviews, commands, nil, audit)
	assert.ErrorIs(t, err, ErrStore)

	open := func(id, command string, keep bool) {
		b, err := reviewdb.Bind("rule_1", targetId, requester, []byte(command))
		require.NoError(t, err)
		_, _, err = reviews.Open(ctx, b, id, time.Minute)
		require.NoError(t, err)
		if keep {
			require.NoError(t, commands.Keep(ctx, id, []byte(command)))
		}
	}
	open("grr_1", "systemctl restart app", true)
	open("grr_masked", "deploy AKIAIOSFODNN7EXAMPLE", true)
	open("grr_bare", "uptime", false)

	t.Run("only reviewers of the project see anything", func(t *testing.T) {
		for name, c := range map[string]struct{ user, id string }{
			"another project": {other, "grr_1"},
			"no user":         {"", "grr_1"},
			"no review":       {approver, "grr_missing"},
		} {
			_, view, err := s.Get(ctx, c.user, c.id)
			assert.ErrorIs(t, err, ErrForbidden, name)
			assert.Empty(t, view.Text, name)
			assert.ErrorIs(t, s.Decide(ctx, c.user, c.id, false), ErrForbidden, name)
		}
		_, err := s.List(ctx, other, projectId)
		assert.ErrorIs(t, err, ErrForbidden)
		assert.Empty(t, audit.events)

		got, err := s.List(ctx, approver, projectId)
		require.NoError(t, err)
		require.Len(t, got, 3)
		assert.Equal(t, "grr_1", got[0].ID)
		assert.Equal(t, targetId, got[0].TargetID)
	})

	t.Run("each operation needs its own action", func(t *testing.T) {
		with := func(missing action.Type) *Service {
			s, err := New(rw, reviews, commands, without(missing), &recorder{})
			require.NoError(t, err)
			return s
		}
		_, err := with(action.List).List(ctx, approver, projectId)
		assert.ErrorIs(t, err, ErrForbidden)
		for _, missing := range []action.Type{action.Read, action.Approve} {
			_, _, err := with(missing).Get(ctx, approver, "grr_1")
			assert.ErrorIs(t, err, ErrForbidden, missing.String())
		}
		assert.ErrorIs(t, with(action.Approve).Decide(ctx, approver, "grr_1", true), ErrForbidden)
		assert.ErrorIs(t, with(action.Deny).Decide(ctx, approver, "grr_1", false), ErrForbidden)
	})

	t.Run("view", func(t *testing.T) {
		r, view, err := s.Get(ctx, approver, "grr_1")
		require.NoError(t, err)
		assert.Equal(t, requester, r.RequesterID)
		assert.Equal(t, "systemctl restart app", view.Text)
		assert.Equal(t, Event{Op: OpView, ReviewID: "grr_1", UserID: approver, ProjectID: projectId, TargetID: targetId, RuleID: "rule_1"}, audit.events[0])
		_, _, err = s.Get(ctx, approver, "grr_bare")
		assert.ErrorIs(t, err, ErrNoCommand)

		audit.err = errors.New("down")
		_, view, err = s.Get(ctx, approver, "grr_1")
		assert.ErrorIs(t, err, ErrAudit)
		assert.Empty(t, view.Text)
		assert.ErrorIs(t, s.Decide(ctx, approver, "grr_1", true), ErrAudit)
		audit.err = nil
	})

	t.Run("decide", func(t *testing.T) {
		assert.ErrorIs(t, s.Decide(ctx, requester, "grr_1", true), ErrForbidden)
		assert.ErrorIs(t, s.Decide(ctx, requester, "grr_1", false), ErrForbidden)
		assert.ErrorIs(t, s.Decide(ctx, approver, "grr_masked", true), ErrMasked)
		assert.ErrorIs(t, s.Decide(ctx, approver, "grr_bare", true), ErrNoCommand)
		require.NoError(t, s.Decide(ctx, approver, "grr_masked", false))
		require.NoError(t, s.Decide(ctx, approver, "grr_bare", false))
		require.NoError(t, s.Decide(ctx, approver, "grr_1", true))
		assert.Equal(t, OpApprove, audit.events[len(audit.events)-1].Op)
		assert.ErrorIs(t, s.Decide(ctx, approver, "grr_1", false), ErrForbidden)

		b, err := reviewdb.Bind("rule_1", targetId, requester, []byte("systemctl restart app"))
		require.NoError(t, err)
		used, err := reviews.Consume(ctx, b)
		require.NoError(t, err)
		assert.Equal(t, "grr_1", used)
	})
}
