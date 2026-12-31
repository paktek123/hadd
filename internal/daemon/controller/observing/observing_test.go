// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observing

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/authtoken"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/host/static"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/session/observation"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/tcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestService(t *testing.T) {
	conn, _ := db.TestSetup(t, "postgres")
	wrap := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrap)
	iamRepo := iam.TestRepo(t, conn, wrap)
	rw := db.New(conn)
	ctx := context.Background()

	o, p := iam.TestScopes(t, iamRepo)
	owner := authtoken.TestAuthToken(t, conn, kmsCache, o.GetPublicId())
	watcher := authtoken.TestAuthToken(t, conn, kmsCache, o.GetPublicId())
	role := iam.TestRole(t, conn, p.GetPublicId())
	iam.TestRoleGrant(t, conn, role.GetPublicId(), "ids=*;type=session;actions=observe")
	iam.TestUserRole(t, conn, role.GetPublicId(), watcher.GetIamUserId())
	iam.TestUserRole(t, conn, role.GetPublicId(), owner.GetIamUserId())

	hc := static.TestCatalogs(t, conn, p.GetPublicId(), 1)[0]
	hs := static.TestSets(t, conn, hc.GetPublicId(), 1)[0]
	h := static.TestHosts(t, conn, hc.GetPublicId(), 1)[0]
	static.TestSetMembers(t, conn, hs.GetPublicId(), []*static.Host{h})
	tar := tcp.TestTarget(ctx, t, conn, p.GetPublicId(), "test", target.WithHostSources([]string{hs.GetPublicId()}))
	sess := session.TestSession(t, conn, wrap, session.ComposedOf{
		UserId:      owner.GetIamUserId(),
		HostId:      h.GetPublicId(),
		TargetId:    tar.GetPublicId(),
		HostSetId:   hs.GetPublicId(),
		AuthTokenId: owner.GetPublicId(),
		ProjectId:   p.GetPublicId(),
		Endpoint:    "tcp://127.0.0.1:22",
	})

	svc, err := New(rw, rw,
		func(opt ...session.Option) (*session.Repository, error) {
			return session.NewRepository(ctx, rw, rw, kmsCache, opt...)
		},
		func(opt ...target.Option) (*target.Repository, error) {
			return target.NewRepository(ctx, rw, rw, kmsCache, opt...)
		},
		func() (*iam.Repository, error) { return iamRepo, nil },
	)
	require.NoError(t, err)

	// A tcp session is not recorded, so it can not be observed.
	asWatcher := Observer{UserId: watcher.GetIamUserId(), AuthTokenId: watcher.GetPublicId()}
	worker := server.TestKmsWorker(t, conn, wrap, server.WithAddress("127.0.0.1:9202"))
	other := server.TestKmsWorker(t, conn, wrap, server.WithAddress("127.0.0.1:9302"))
	_, reason, err := svc.Issue(ctx, observation.Observer, sess.PublicId, asWatcher)
	require.ErrorIs(t, err, observation.ErrRefused)
	assert.Equal(t, observation.ReasonNotLive, reason, "no connection yet")

	session.TestState(t, conn, sess.PublicId, session.StatusActive)
	connRepo, err := session.NewConnectionRepository(ctx, rw, rw, kmsCache)
	require.NoError(t, err)
	_, err = connRepo.AuthorizeConnection(ctx, sess.PublicId, worker.PublicId)
	require.NoError(t, err)

	_, reason, err = svc.Issue(ctx, observation.Observer, sess.PublicId, asWatcher)
	require.ErrorIs(t, err, observation.ErrRefused)
	assert.Equal(t, observation.ReasonNotRecorded, reason)

	svc.recorded = func(context.Context, string) (bool, error) { return true, nil }

	_, reason, err = svc.Issue(ctx, observation.Observer, sess.PublicId, Observer{UserId: owner.GetIamUserId(), AuthTokenId: owner.GetPublicId()})
	require.ErrorIs(t, err, observation.ErrRefused)
	assert.Equal(t, observation.ReasonOwnSession, reason)

	grant, _, err := svc.Issue(ctx, observation.Observer, sess.PublicId, asWatcher)
	require.NoError(t, err)
	assert.NotEmpty(t, grant.Token)
	assert.NotEmpty(t, grant.Certificate)
	assert.Equal(t, []string{"127.0.0.1:9202"}, grant.Addresses)
	assert.Empty(t, grant.WebAddresses, "the worker has no listener for browsers")

	// A browser is offered the listener of a serving worker only.
	for _, w := range []struct{ id, address string }{{worker.PublicId, "worker.example.com:9203"}, {other.PublicId, "other.example.com:9203"}} {
		_, err = rw.Exec(ctx, "insert into server_worker_observe_address (worker_id, address) values (?, ?)", []any{w.id, w.address})
		require.NoError(t, err)
	}
	web, _, err := svc.Issue(ctx, observation.Observer, sess.PublicId, asWatcher)
	require.NoError(t, err)
	assert.Equal(t, []string{"worker.example.com:9203"}, web.WebAddresses)
	assert.Equal(t, []string{"127.0.0.1:9202"}, web.Addresses)

	confirmed, err := svc.Confirm(ctx, grant.Token, worker.PublicId, false)
	require.NoError(t, err)
	assert.Equal(t, sess.PublicId, confirmed.SessionId)
	assert.Equal(t, watcher.GetIamUserId(), confirmed.UserId)

	for name, tc := range map[string]struct{ token, worker string }{
		"a worker not serving the session": {grant.Token, other.PublicId},
		"an unknown token":                 {"guess", worker.PublicId},
		"no token":                         {"", worker.PublicId},
		"no worker":                        {grant.Token, ""},
	} {
		_, err := svc.Confirm(ctx, tc.token, tc.worker, false)
		assert.ErrorIs(t, err, observation.ErrRefused, name)
	}

	// A token nobody used in time is dead.
	unused, _, err := svc.Issue(ctx, observation.Observer, sess.PublicId, asWatcher)
	require.NoError(t, err)
	_, err = rw.Exec(ctx, "update session_observation_token set create_time = create_time - interval '2 minutes' where token_hash = decode(?, 'hex')", []any{hashToken(unused.Token)})
	require.NoError(t, err)
	_, err = svc.Confirm(ctx, unused.Token, worker.PublicId, false)
	assert.ErrorIs(t, err, observation.ErrRefused)

	// Removing the grant ends an observation at its next confirmation.
	_, err = rw.Exec(ctx, "delete from iam_role_grant where role_id = ?", []any{role.GetPublicId()})
	require.NoError(t, err)
	_, err = svc.Confirm(ctx, grant.Token, worker.PublicId, false)
	assert.ErrorIs(t, err, observation.ErrRefused)

	// Moderating needs its own grant, and a token keeps the role it was issued
	// for.
	iam.TestRoleGrant(t, conn, role.GetPublicId(), "ids=*;type=session;actions=observe")
	_, reason, err = svc.Issue(ctx, observation.Moderator, sess.PublicId, asWatcher)
	require.ErrorIs(t, err, observation.ErrRefused)
	assert.Equal(t, observation.ReasonNotGranted, reason)
	reason, err = svc.MayTerminate(ctx, sess.PublicId, asWatcher)
	require.ErrorIs(t, err, observation.ErrRefused)
	assert.Equal(t, observation.ReasonNotGranted, reason)

	iam.TestRoleGrant(t, conn, role.GetPublicId(), "ids=*;type=session;actions=moderate")
	_, err = svc.MayTerminate(ctx, sess.PublicId, asWatcher)
	require.NoError(t, err)
	reason, err = svc.MayTerminate(ctx, sess.PublicId, Observer{UserId: owner.GetIamUserId(), AuthTokenId: owner.GetPublicId()})
	require.ErrorIs(t, err, observation.ErrRefused)
	assert.Equal(t, observation.ReasonOwnSession, reason)

	moderating, _, err := svc.Issue(ctx, observation.Moderator, sess.PublicId, asWatcher)
	require.NoError(t, err)
	confirmed, err = svc.Confirm(ctx, moderating.Token, worker.PublicId, false)
	require.NoError(t, err)
	assert.Equal(t, observation.Moderator, confirmed.Role)
	_, err = rw.Exec(ctx, "delete from iam_role_grant where role_id = ? and canonical_grant like '%actions=moderate%'", []any{role.GetPublicId()})
	require.NoError(t, err)
	_, err = svc.Confirm(ctx, moderating.Token, worker.PublicId, false)
	assert.ErrorIs(t, err, observation.ErrRefused, "observe does not keep a moderator")
	confirmed, err = svc.Confirm(ctx, grant.Token, worker.PublicId, false)
	require.NoError(t, err)
	assert.Equal(t, observation.Observer, confirmed.Role)

	// So does logging out.
	_, err = svc.Confirm(ctx, grant.Token, worker.PublicId, false)
	require.NoError(t, err)
	_, err = rw.Exec(ctx, "delete from auth_token where public_id = ?", []any{watcher.GetPublicId()})
	require.NoError(t, err)
	_, err = svc.Confirm(ctx, grant.Token, worker.PublicId, false)
	assert.ErrorIs(t, err, observation.ErrRefused)
}
