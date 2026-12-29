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
	lookup := func(w *worker.TestWorker, workerId string) error {
		cc := w.Worker().GrpcClientConn.Load()
		if cc == nil {
			return status.Error(codes.Unavailable, "no connection")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := pbs.NewSessionServiceClient(cc).LookupSession(ctx, &pbs.LookupSessionRequest{SessionId: "s_1234567890", WorkerId: workerId})
		return err
	}
	// The session lookup of a missing session also answers PermissionDenied, so
	// a refusal of the caller is told apart by its message.
	const refusal = "the call is not proven to come from the worker it names"
	assertRefused := func(err error, msg string) {
		t.Helper()
		assert.Equal(t, refusal, status.Convert(err).Message(), msg)
	}
	assertAccepted := func(err error, msg string) {
		t.Helper()
		require.Error(t, err, msg)
		assert.NotEqual(t, refusal, status.Convert(err).Message(), msg)
		assert.NotEqual(t, codes.Unavailable, status.Code(err), msg)
	}

	// proven returns the worker id of the connection that carries a call of w
	// that names workerId.
	proven := func(w *worker.TestWorker, workerId string) string {
		mu.Lock()
		keyId = ""
		mu.Unlock()
		_ = lookup(w, workerId)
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
	assertAccepted(lookup(kmsWorker, kmsId), "own id")
	assertAccepted(lookup(pkiWorker, pkiId), "own id")
	assertRefused(lookup(kmsWorker, pkiId), "another worker")
	assertRefused(lookup(pkiWorker, kmsId), "another worker")
	_, err := pbs.NewServerCoordinationServiceClient(kmsWorker.Worker().GrpcClientConn.Load()).RoutingInfo(context.Background(),
		&pbs.RoutingInfoRequest{WorkerStatus: &servers.ServerWorkerStatus{
			PublicId: pkiId, Address: "127.0.0.1:1", ReleaseVersion: "Boundary v1.0.0", OperationalState: "active", LocalStorageState: "available",
		}})
	assertRefused(err, "another worker's status")

	// A worker registers through another worker, and its requests arrive with
	// that worker's key. Its signature proves that they are its own.
	child, childId := worker.NewAuthorizedPkiTestWorker(t, tc.ServersRepo(), "child-worker", pkiWorker.ProxyAddrs())
	require.NotEqual(t, pkiId, childId)
	require.Eventually(t, func() bool {
		return proven(child, childId) == pkiId
	}, 60*time.Second, 500*time.Millisecond, "relayed worker")
	assertAccepted(lookup(child, childId), "relayed, own id")
	assertRefused(lookup(child, pkiId), "relayed, naming the relaying worker")
	// status reports the relaying worker over the connection of a relayed one.
	report := func(w *worker.TestWorker, workerId string) error {
		_, err := pbs.NewServerCoordinationServiceClient(w.Worker().GrpcClientConn.Load()).RoutingInfo(context.Background(),
			&pbs.RoutingInfoRequest{WorkerStatus: &servers.ServerWorkerStatus{
				PublicId: workerId, Address: "127.0.0.1:1", ReleaseVersion: "Boundary v1.0.0", OperationalState: "active", LocalStorageState: "available",
			}})
		return err
	}
	assertRefused(report(child, pkiId), "relayed, the relaying worker's status")

	// A KMS worker behind a KMS worker.
	kmsChild := worker.NewTestWorker(t, &worker.TestWorkerOpts{
		Name:             "kms-child",
		WorkerAuthKms:    tc.Config().WorkerAuthKms,
		InitialUpstreams: kmsWorker.ProxyAddrs(),
	})
	t.Cleanup(kmsChild.Shutdown)
	var kmsChildId string
	require.Eventually(t, func() bool {
		workers, err := tc.ServersRepo().ListWorkers(context.Background(), []string{"global"})
		if err != nil {
			return false
		}
		for _, w := range workers {
			if w.GetName() == "kms-child" {
				kmsChildId = w.GetPublicId()
			}
		}
		return kmsChildId != "" && proven(kmsChild, kmsChildId) == kmsId
	}, 60*time.Second, 500*time.Millisecond, "relayed kms worker")
	assertAccepted(lookup(kmsChild, kmsChildId), "relayed kms, own id")
	assertRefused(lookup(kmsChild, kmsId), "relayed kms, naming the relaying worker")
	assertRefused(report(kmsChild, kmsId), "relayed kms, the relaying worker's status")
}
