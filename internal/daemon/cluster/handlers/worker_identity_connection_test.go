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
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/server"
	"github.com/stretchr/testify/require"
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

	// proven returns the worker id the connection of w proves.
	proven := func(w *worker.TestWorker) string {
		mu.Lock()
		keyId = ""
		mu.Unlock()
		cc := w.Worker().GrpcClientConn.Load()
		if cc == nil {
			return ""
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		// The session does not exist: only the caller matters here.
		_, _ = pbs.NewSessionServiceClient(cc).LookupSession(ctx, &pbs.LookupSessionRequest{SessionId: "s_1234567890", WorkerId: "w_1234567890"})
		mu.Lock()
		defer mu.Unlock()
		if keyId == "" {
			return ""
		}
		id, err := tc.ServersRepo().LookupWorkerIdByKeyId(ctx, keyId)
		require.NoError(t, err)
		return id
	}

	require.Eventually(t, func() bool {
		return proven(pkiWorker) == pkiId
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
		return proven(kmsWorker) == kmsId
	}, 30*time.Second, 500*time.Millisecond, "kms worker")
	require.NotEqual(t, pkiId, kmsId)

	// A worker registers through another worker, and its requests arrive with
	// that worker's key.
	child, childId := worker.NewAuthorizedPkiTestWorker(t, tc.ServersRepo(), "child-worker", pkiWorker.ProxyAddrs())
	require.NotEqual(t, pkiId, childId)
	require.Eventually(t, func() bool {
		return proven(child) == pkiId
	}, 60*time.Second, 500*time.Millisecond, "relayed worker")
}
