// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	"github.com/paktek123/hadd/internal/daemon/cluster"
	"github.com/paktek123/hadd/internal/event"
)

// peerKeyIdFn is a variable so that tests can observe the callers.
var peerKeyIdFn = cluster.PeerKeyId

// callerIsWorker reports whether keyId, which authenticated the connection of
// the request, belongs to the worker. A request relayed by another worker is
// made with that worker's key, so it does not. It fails closed.
func (ws *workerServiceServer) callerIsWorker(ctx context.Context, keyId, workerId string) bool {
	const op = "handlers.(workerServiceServer).callerIsWorker"
	if keyId == "" || workerId == "" || ws.serversRepoFn == nil {
		return false
	}
	repo, err := ws.serversRepoFn()
	if err != nil {
		event.WriteError(ctx, op, err)
		return false
	}
	id, err := repo.LookupWorkerIdByKeyId(ctx, keyId)
	if err != nil {
		event.WriteError(ctx, op, err)
		return false
	}
	return id == workerId
}
