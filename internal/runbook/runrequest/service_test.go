// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package runrequest

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/runbook"
	runbookdb "github.com/paktek123/hadd/internal/runbook/db"
	"github.com/paktek123/hadd/internal/runbook/run"
	"github.com/paktek123/hadd/internal/runbook/runaccess"
	"github.com/paktek123/hadd/internal/runbook/source"
	"github.com/paktek123/hadd/internal/session"
	targets "github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type events struct {
	run    []runbook.Event
	access []runaccess.Event
	err    error
}

func (e *events) Emit(_ context.Context, ev runbook.Event) error {
	if e.err == nil {
		e.run = append(e.run, ev)
	}
	return e.err
}

type accessEvents struct{ *events }

func (a accessEvents) Emit(_ context.Context, ev runaccess.Event) error {
	a.access = append(a.access, ev)
	return nil
}

type deciders map[string]string

func (d deciders) CanDecide(_ context.Context, userID, projectID, _ string) bool {
	return d[userID] == projectID
}

func TestService(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	iamRepo := iam.TestRepo(t, conn, wrapper)

	composed := session.TestSessionParams(t, conn, wrapper, iamRepo)
	projectID := composed.ProjectId
	target := ssh.TestTarget(ctx, t, conn, projectID, "ssh target")
	composed.TargetId = target.GetPublicId()
	targets.TestTargetAddress(t, conn, target.GetPublicId(), "127.0.0.1")
	composed.HostSetId, composed.HostId = "", ""
	requester := composed.UserId
	approver := iam.TestUser(t, iamRepo, "global").PublicId
	outsider := iam.TestUser(t, iamRepo, "global").PublicId
	newSession := func() string {
		return session.TestSession(t, conn, wrapper, composed).PublicId
	}

	script := []byte("echo \"$RB_SERVICE\"\n")
	sha := strings.Repeat("a", 40)
	fetcher := &source.FakeFetcher{}
	fetcher.Add(sha, "restart.sh", script)

	defs, err := runbookdb.NewRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	stored, err := runbook.NewStoredDefinition("rb_1234567890", projectID, runbook.Definition{
		Name: "restart", Interpreter: "sh", Script: script,
		Parameters: []runbook.Parameter{{Name: "SERVICE", Type: runbook.TypeString, Regex: "[a-zA-Z-]+", Default: "api", HasDefault: true}},
		Selector:   runbook.TargetSelector{TargetIDs: []string{target.GetPublicId()}},
	}, sha, "restart.sh")
	require.NoError(t, err)
	stored.Repository = "ops"
	stored, err = defs.Create(ctx, stored)
	require.NoError(t, err)

	audit := &events{}
	deps := Deps{
		Reader: rw, Writer: rw, Kms: kmsCache, Definitions: defs, Fetcher: fetcher,
		Events: audit, Access: accessEvents{audit}, Authorizer: deciders{approver: projectID, requester: projectID},
	}
	s, err := New(deps)
	require.NoError(t, err)
	missing := deps
	missing.Authorizer = nil
	_, err = New(missing)
	assert.ErrorIs(t, err, ErrStore)

	const value = "CANARY-value"
	request := func(sessionID string) Request {
		return Request{UserID: requester, RunbookID: stored.Id, SessionID: sessionID, Params: map[string]string{"SERVICE": value}, TTL: time.Hour}
	}
	approve := func(t *testing.T, id string) {
		t.Helper()
		_, err := s.Show(ctx, approver, id)
		require.NoError(t, err)
		require.NoError(t, s.Decide(ctx, approver, id, true))
	}
	count := func(t *testing.T) int {
		t.Helper()
		rows, err := rw.Query(ctx, "select count(*) from runbook_approval", nil)
		require.NoError(t, err)
		defer rows.Close()
		require.True(t, rows.Next())
		var n int
		require.NoError(t, rows.Scan(&n))
		return n
	}

	t.Run("a refused request stores nothing", func(t *testing.T) {
		sess := newSession()
		for name, c := range map[string]struct {
			change func(*Request)
			want   error
		}{
			"another user's session": {func(r *Request) { r.UserID = approver }, ErrForbidden},
			"no session":             {func(r *Request) { r.SessionID = "s_missing" }, ErrForbidden},
			"no runbook":             {func(r *Request) { r.RunbookID = "rb_missing" }, ErrRunbook},
			"bad value":              {func(r *Request) { r.Params = map[string]string{"SERVICE": "a;b"} }, ErrParameters},
			"unknown parameter":      {func(r *Request) { r.Params = map[string]string{"OTHER": "a"} }, ErrParameters},
			"no ttl":                 {func(r *Request) { r.TTL = 0 }, ErrForbidden},
		} {
			r := request(sess)
			c.change(&r)
			_, err := s.Request(ctx, r)
			assert.ErrorIs(t, err, c.want, name)
		}
		audit.err = errors.New("down")
		_, err := s.Request(ctx, request(sess))
		assert.ErrorIs(t, err, ErrAudit)
		audit.err = nil
		assert.Zero(t, count(t))
		assert.Empty(t, audit.run)
	})

	t.Run("request, approve and start once", func(t *testing.T) {
		sess := newSession()
		id, err := s.Request(ctx, request(sess))
		require.NoError(t, err)
		_, err = s.Request(ctx, request(sess))
		assert.ErrorIs(t, err, ErrExists)

		rows, err := rw.Query(ctx, "select fingerprint from runbook_approval where public_id = ?", []any{id})
		require.NoError(t, err)
		require.True(t, rows.Next())
		var print string
		require.NoError(t, rows.Scan(&print))
		require.NoError(t, rows.Close())
		assert.Regexp(t, "^v1:[^:]+:[0-9a-f]{64}$", print)

		_, _, err = s.Start(ctx, sess, "sc_1", "w_1")
		assert.ErrorIs(t, err, ErrNotUsable, "not approved yet")
		_, err = s.Show(ctx, outsider, id)
		assert.ErrorIs(t, err, ErrForbidden)
		assert.ErrorIs(t, s.Decide(ctx, outsider, id, true), ErrForbidden)
		assert.ErrorIs(t, s.Decide(ctx, requester, id, true), ErrForbidden, "self approval")
		assert.ErrorIs(t, s.Decide(ctx, approver, id, true), runaccess.ErrNotSeen)

		v, err := s.Show(ctx, approver, id)
		require.NoError(t, err)
		assert.Equal(t, sha, v.CommitSHA)
		assert.Equal(t, target.GetPublicId(), v.TargetID)
		assert.Equal(t, []Parameter{{Name: "SERVICE", Value: value, Default: "api", HasDefault: true}}, v.Parameters)
		require.NoError(t, s.Decide(ctx, approver, id, true))

		got, req, err := s.Start(ctx, sess, "sc_1", "w_1")
		require.NoError(t, err)
		assert.Equal(t, id, got)
		// What Start returns is what the dispatcher accepts.
		_, err = run.Prepare(ctx, fetcher, req)
		require.NoError(t, err)
		_, _, err = s.Start(ctx, sess, "sc_2", "w_1")
		assert.ErrorIs(t, err, ErrNotUsable, "used twice")

		require.Len(t, audit.run, 2)
		assert.Equal(t, runbook.EventRunRequested, audit.run[0].Type)
		assert.Equal(t, runbook.EventRunStarted, audit.run[1].Type)
		for _, ev := range audit.run {
			assert.Equal(t, []string{"SERVICE"}, ev.ParamNames)
			assert.Equal(t, sess, ev.SessionId)
		}
	})

	t.Run("a session without a run", func(t *testing.T) {
		_, _, err := s.Start(ctx, newSession(), "sc_1", "w_1")
		assert.ErrorIs(t, err, ErrNoRun)
	})

	t.Run("a changed definition is neither shown, approved nor started", func(t *testing.T) {
		before, after := newSession(), newSession()
		waiting, err := s.Request(ctx, request(before))
		require.NoError(t, err)
		approved, err := s.Request(ctx, request(after))
		require.NoError(t, err)
		approve(t, approved)

		other := strings.Repeat("b", 40)
		fetcher.Add(other, "restart.sh", script)
		changed := stored
		changed.SourceCommitSHA = other
		stored, err = defs.Update(ctx, changed)
		require.NoError(t, err)

		_, err = s.Show(ctx, approver, waiting)
		assert.ErrorIs(t, err, ErrChanged)
		assert.ErrorIs(t, s.Decide(ctx, approver, waiting, true), ErrChanged)
		require.NoError(t, s.Decide(ctx, approver, waiting, false), "it can still be denied")
		_, _, err = s.Start(ctx, after, "sc_1", "w_1")
		assert.ErrorIs(t, err, ErrChanged)
	})

	t.Run("a moderated session has no runs", func(t *testing.T) {
		_, err := rw.Exec(ctx, "insert into target_moderation_requirement (target_id) values (?)", []any{target.GetPublicId()})
		require.NoError(t, err)
		sess := newSession()
		_, err = rw.Exec(ctx, "delete from target_moderation_requirement where target_id = ?", []any{target.GetPublicId()})
		require.NoError(t, err)
		_, err = s.Request(ctx, request(sess))
		assert.ErrorIs(t, err, ErrForbidden)
	})

	t.Run("a session with another connection, or ended", func(t *testing.T) {
		sess := newSession()
		id, err := s.Request(ctx, request(sess))
		require.NoError(t, err)
		approve(t, id)
		c := session.TestConnection(t, conn, sess, "127.0.0.1", 1111, "127.0.0.1", 22, "127.0.0.1")
		_, _, err = s.Start(ctx, sess, "sc_1", "w_1")
		assert.ErrorIs(t, err, ErrNotUsable, "a second connection")

		audit.err = errors.New("down")
		_, _, err = s.Start(ctx, sess, c.PublicId, "w_1")
		assert.ErrorIs(t, err, ErrAudit)
		audit.err = nil
		_, _, err = s.Start(ctx, sess, c.PublicId, "w_1")
		require.NoError(t, err, "a failed audit event uses nothing up")
	})
}
