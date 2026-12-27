// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/go-secure-stdlib/base62"
	"github.com/paktek123/hadd/internal/authtoken"
	"github.com/paktek123/hadd/internal/daemon/controller/downstream"
	"github.com/paktek123/hadd/internal/db"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/host/static"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/ssh"
	"github.com/paktek123/hadd/internal/types/scope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// A refused connection leaves no connection record, so it does not use up the
// session's connection limit.
func TestAuthorizeConnection_RefusalUsesNoConnection(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	require.NoError(t, kmsCache.CreateKeys(ctx, scope.Global.String(), kms.WithRandomReader(rand.Reader)))
	current := connectionRouteFn
	t.Cleanup(func() { connectionRouteFn = current })
	connectionRouteFn = singleHopConnectionRoute

	org, prj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	var workerKeyId string
	worker := server.TestPkiWorker(t, conn, wrapper, server.WithTestPkiWorkerAuthorizedKeyId(&workerKeyId))
	at := authtoken.TestAuthToken(t, conn, kmsCache, org.GetPublicId())
	hc := static.TestCatalogs(t, conn, prj.GetPublicId(), 1)[0]
	hs := static.TestSets(t, conn, hc.GetPublicId(), 1)[0]
	h := static.TestHosts(t, conn, hc.GetPublicId(), 1)[0]
	static.TestSetMembers(t, conn, hs.GetPublicId(), []*static.Host{h})
	tar := ssh.TestTarget(ctx, t, conn, prj.GetPublicId(), "test", target.WithHostSources([]string{hs.GetPublicId()}))

	sess := session.TestSession(t, conn, wrapper, session.ComposedOf{
		UserId: at.GetIamUserId(), HostId: h.GetPublicId(), TargetId: tar.GetPublicId(),
		HostSetId: hs.GetPublicId(), AuthTokenId: at.GetPublicId(), ProjectId: prj.GetPublicId(),
		Endpoint: "tcp://127.0.0.1:22", ConnectionLimit: 1,
	})
	sessionRepoFn := func(opts ...session.Option) (*session.Repository, error) {
		return session.NewRepository(ctx, rw, rw, kmsCache, opts...)
	}
	repo, err := sessionRepoFn()
	require.NoError(t, err)
	tofu, err := base62.Random(20)
	require.NoError(t, err)
	_, _, err = repo.ActivateSession(ctx, sess.GetPublicId(), sess.Version, []byte(tofu))
	require.NoError(t, err)

	// With no target repository the ssh session input cannot be built.
	s := NewWorkerServiceServer(
		func() (*server.Repository, error) { return server.NewRepository(ctx, rw, rw, kmsCache) },
		func() (*server.WorkerAuthRepositoryStorage, error) {
			return server.NewRepositoryStorage(ctx, rw, rw, kmsCache)
		},
		sessionRepoFn,
		func() (*session.ConnectionRepository, error) {
			return session.NewConnectionRepository(ctx, rw, rw, kmsCache)
		},
		nil, new(sync.Map), kmsCache, new(atomic.Int64), &fakeControllerExtension{reader: rw, writer: rw})

	// The stored injected credential of an ssh session is never returned by
	// LookupSession; the injection reads it for the session input only.
	credential, err := proto.Marshal(&pbs.Credential{Credential: &pbs.Credential_UsernamePassword{
		UsernamePassword: &pbs.UsernamePassword{Username: "u", Password: "canary-password"},
	}})
	require.NoError(t, err)
	require.NoError(t, repo.AddSessionCredentials(ctx, prj.GetPublicId(), sess.GetPublicId(),
		[]session.Credential{credential}))
	looked, err := s.LookupSession(ctx, &pbs.LookupSessionRequest{SessionId: sess.GetPublicId(), WorkerId: worker.GetPublicId()})
	require.NoError(t, err)
	assert.Empty(t, looked.GetCredentials()) //nolint:staticcheck // the field the worker reads today
	stored, _, err := repo.LookupSession(ctx, sess.GetPublicId())
	require.NoError(t, err)
	got, err := s.sshInjectionFor(stored).credentials(ctx, sess.GetPublicId())
	require.NoError(t, err)
	assert.Equal(t, []session.Credential{credential}, got)

	for range 2 {
		_, err = s.AuthorizeConnection(ctx, &pbs.AuthorizeConnectionRequest{SessionId: sess.GetPublicId(), WorkerId: worker.GetPublicId()})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "connection limit")
	}
	// The same holds when no route to the egress worker can be found.
	connectionRouteFn = func(_ context.Context, _ *server.Worker, _ *session.Session, _ *server.Repository, _ downstream.Graph) ([]string, error) {
		return nil, errors.New("no route")
	}
	for range 2 {
		_, err = s.AuthorizeConnection(ctx, &pbs.AuthorizeConnectionRequest{SessionId: sess.GetPublicId(), WorkerId: worker.GetPublicId()})
		require.ErrorContains(t, err, "no route")
	}
	var count int
	rows, err := rw.Query(ctx, "select count(*) from session_connection where session_id = ?", []any{sess.GetPublicId()})
	require.NoError(t, err)
	defer rows.Close()
	require.True(t, rows.Next())
	require.NoError(t, rows.Scan(&count))
	assert.Zero(t, count)
}
