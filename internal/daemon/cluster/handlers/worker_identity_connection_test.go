// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/cluster/handlers"
	"github.com/paktek123/hadd/internal/daemon/controller"
	"github.com/paktek123/hadd/internal/daemon/worker"
	servers "github.com/paktek123/hadd/internal/gen/controller/servers"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A real worker connection, with KMS and with worker-led registration, proves
// which worker it is.
func TestWorkerConnectionProvesWorker(t *testing.T) {
	var mu sync.Mutex
	var keyId string
	restore := handlers.ObservePeerKeyId(func(id string) {
		mu.Lock()
		defer mu.Unlock()
		keyId = id
	})
	t.Cleanup(restore)

	tc := controller.NewTestController(t, nil)
	kmsWorker := worker.NewTestWorker(t, &worker.TestWorkerOpts{
		Name:             "kms-worker",
		WorkerAuthKms:    tc.Config().WorkerAuthKms,
		InitialUpstreams: tc.ClusterAddrs(),
	})
	pkiWorker, pkiId := worker.NewAuthorizedPkiTestWorker(t, tc.ServersRepo(), "pki-worker", tc.ClusterAddrs())

	// lookup makes a call over w's connection that names workerId. The session
	// does not exist: only the caller matters here.
	lookup := func(w *worker.TestWorker, workerId string) codes.Code {
		cc := w.Worker().GrpcClientConn.Load()
		if cc == nil {
			return codes.Unavailable
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := pbs.NewSessionServiceClient(cc).LookupSession(ctx, &pbs.LookupSessionRequest{SessionId: "s_1234567890", WorkerId: workerId})
		return status.Code(err)
	}

	// proven returns the worker id of the connection that carries a call of w
	// that names workerId.
	proven := func(w *worker.TestWorker, workerId string) string {
		mu.Lock()
		keyId = ""
		mu.Unlock()
		lookup(w, workerId)
		mu.Lock()
		defer mu.Unlock()
		if keyId == "" {
			return ""
		}
		id, err := tc.ServersRepo().LookupWorkerIdByKeyId(context.Background(), keyId)
		require.NoError(t, err)
		return id
	}

	require.Eventually(t, func() bool {
		return proven(pkiWorker, pkiId) == pkiId
	}, 30*time.Second, 500*time.Millisecond, "worker-led worker")

	var kmsId string
	require.Eventually(t, func() bool {
		workers, err := tc.ServersRepo().ListWorkers(context.Background(), []string{"global"})
		if err != nil {
			return false
		}
		var w *server.Worker
		for _, c := range workers {
			if c.GetName() == "kms-worker" {
				w = c
			}
		}
		if w == nil {
			return false
		}
		kmsId = w.GetPublicId()
		return proven(kmsWorker, kmsId) == kmsId
	}, 30*time.Second, 500*time.Millisecond, "kms worker")
	require.NotEqual(t, pkiId, kmsId)

	// A worker can not name another worker.
	assert.Equal(t, codes.PermissionDenied, lookup(kmsWorker, pkiId))
	assert.Equal(t, codes.PermissionDenied, lookup(pkiWorker, kmsId))
	_, err := pbs.NewServerCoordinationServiceClient(kmsWorker.Worker().GrpcClientConn.Load()).RoutingInfo(context.Background(),
		&pbs.RoutingInfoRequest{WorkerStatus: &servers.ServerWorkerStatus{
			PublicId: pkiId, Address: "127.0.0.1:1", ReleaseVersion: "Boundary v1.0.0", OperationalState: "active", LocalStorageState: "available",
		}})
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "another worker's status")

	// A worker registers through another worker, and its requests arrive with
	// that worker's key. Its signature proves that they are its own.
	child, childId := worker.NewAuthorizedPkiTestWorker(t, tc.ServersRepo(), "child-worker", pkiWorker.ProxyAddrs())
	require.NotEqual(t, pkiId, childId)
	require.Eventually(t, func() bool {
		return proven(child, childId) == pkiId
	}, 60*time.Second, 500*time.Millisecond, "relayed worker")
	assert.Equal(t, codes.PermissionDenied, lookup(child, pkiId), "naming the relaying worker")
}
