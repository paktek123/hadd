// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/paktek123/hadd/internal/authtoken"
	"github.com/paktek123/hadd/internal/db"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/host/static"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/tcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The bucket key goes only to the worker the connection is authenticated as.
func TestLookupSessionRecordingBucketCaller(t *testing.T) {
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	kmsCache := kms.TestKms(t, conn, wrapper)
	org, prj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))

	at := authtoken.TestAuthToken(t, conn, kmsCache, org.GetPublicId())
	hc := static.TestCatalogs(t, conn, prj.GetPublicId(), 1)[0]
	hs := static.TestSets(t, conn, hc.GetPublicId(), 1)[0]
	h := static.TestHosts(t, conn, hc.GetPublicId(), 1)[0]
	static.TestSetMembers(t, conn, hs.GetPublicId(), []*static.Host{h})
	tar := tcp.TestTarget(ctx, t, conn, prj.GetPublicId(), "test", target.WithHostSources([]string{hs.GetPublicId()}))
	sess := session.TestSession(t, conn, wrapper, session.ComposedOf{
		UserId:      at.GetIamUserId(),
		HostId:      h.GetPublicId(),
		TargetId:    tar.GetPublicId(),
		HostSetId:   hs.GetPublicId(),
		AuthTokenId: at.GetPublicId(),
		ProjectId:   prj.GetPublicId(),
		Endpoint:    "tcp://127.0.0.1:22",
	})
	one := server.TestPkiWorker(t, conn, wrapper)
	two := server.TestPkiWorker(t, conn, wrapper)
	databaseWrapper, err := kmsCache.GetWrapper(ctx, "global", kms.KeyPurposeDatabase)
	require.NoError(t, err)
	auth := server.TestWorkerAuth(t, conn, one, databaseWrapper)

	s := NewWorkerServiceServer(
		func() (*server.Repository, error) { return server.NewRepository(ctx, rw, rw, kmsCache) },
		nil,
		func(opts ...session.Option) (*session.Repository, error) {
			return session.NewRepository(ctx, rw, rw, kmsCache, opts...)
		},
		func() (*session.ConnectionRepository, error) {
			return session.NewConnectionRepository(ctx, rw, rw, kmsCache)
		},
		nil, new(sync.Map), kmsCache, new(atomic.Int64), &fakeControllerExtension{reader: rw, writer: rw})
	s.recordingBucketFn = func(context.Context, string, string) (*pbs.RecordingBucket, error) {
		return &pbs.RecordingBucket{StorageBucketId: "sb_1"}, nil
	}

	old := peerKeyIdFn
	t.Cleanup(func() { peerKeyIdFn = old })

	for name, tc := range map[string]struct {
		keyId, worker string
		want          bool
	}{
		"own name":              {auth.WorkerKeyIdentifier, one.GetPublicId(), true},
		"another worker's name": {auth.WorkerKeyIdentifier, two.GetPublicId(), false},
		"unknown key":           {"unknown", one.GetPublicId(), false},
		"unauthenticated":       {"", one.GetPublicId(), false},
	} {
		peerKeyIdFn = func(context.Context) string { return tc.keyId }
		resp, err := s.LookupSession(ctx, &pbs.LookupSessionRequest{SessionId: sess.GetPublicId(), WorkerId: tc.worker})
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, resp.GetRecordingBucket() != nil, name)
	}
}
