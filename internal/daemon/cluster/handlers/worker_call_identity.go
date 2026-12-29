// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/hashicorp/nodeenrollment/types"
	"github.com/paktek123/hadd/internal/daemon/cluster"
	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/types/scope"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// unprovenWorkerCallMessage is the message of a refused call.
const unprovenWorkerCallMessage = "the call is not proven to come from the worker it names"

// WorkerCallIdentityInterceptor refuses a worker's call that names a worker
// which did not make it. A call that names a worker is accepted when that worker
// signed it, or when the call was not relayed and that worker is the one whose
// connection carries it. It fails closed.
func WorkerCallIdentityInterceptor(
	serversRepoFn common.ServersRepoFactory,
	workerAuthRepoFn common.WorkerAuthRepoStorageFactory,
) grpc.UnaryServerInterceptor {
	v := &workerCallVerifier{serversRepoFn: serversRepoFn, workerAuthRepoFn: workerAuthRepoFn}
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		const op = "handlers.WorkerCallIdentityInterceptor"
		if err := v.verify(ctx, info.FullMethod, req); err != nil {
			event.WriteError(ctx, op, err, event.WithInfoMsg("refusing worker call", "method", info.FullMethod))
			return nil, status.Error(codes.PermissionDenied, unprovenWorkerCallMessage)
		}
		return handler(ctx, req)
	}
}

type workerCallVerifier struct {
	serversRepoFn    common.ServersRepoFactory
	workerAuthRepoFn common.WorkerAuthRepoStorageFactory

	// peers holds the worker of each connection key id that has been resolved.
	// A connection stays open after its key is replaced, when the key is no
	// longer on record.
	peers sync.Map
}

// resolvedPeer is the worker that a connection key id was on record for.
type resolvedPeer struct {
	workerId string
	// created tells the worker apart from a later one with the same id, as a
	// KMS worker that is deleted and enrols again has.
	created time.Time
}

// namedWorker is how a request names the worker it is from.
type namedWorker interface {
	proto.Message
	GetWorkerId() string
}

// verify returns an error when req names a worker that the call is not proven to
// come from. Requests that name no worker pass.
func (v *workerCallVerifier) verify(ctx context.Context, method string, req any) error {
	switch r := req.(type) {
	case *pbs.LookupSessionRequest, *pbs.AuthorizeConnectionRequest, *pbs.ConfirmObservationRequest,
		*pbs.StatisticsRequest, *pbs.SessionInfoRequest:
		named := r.(namedWorker)
		return v.verifyWorker(ctx, method, named, func(*server.Repository) (string, error) {
			return named.GetWorkerId(), nil
		})
	case *pbs.RoutingInfoRequest:
		st := r.GetWorkerStatus()
		return v.verifyWorker(ctx, method, r, func(repo *server.Repository) (string, error) {
			return statusWorkerId(ctx, repo, st.GetPublicId(), st.GetKeyId(), st.GetName())
		})
	case *pbs.StatusRequest:
		st := r.GetWorkerStatus()
		return v.verifyWorker(ctx, method, r, func(repo *server.Repository) (string, error) {
			return statusWorkerId(ctx, repo, st.GetPublicId(), st.GetKeyId(), st.GetName())
		})
	}
	return nil
}

// statusWorkerId is the id of the worker whose status a request reports, found
// in the order that UpsertWorkerStatus uses.
func statusWorkerId(ctx context.Context, repo *server.Repository, publicId, keyId, name string) (string, error) {
	switch {
	case publicId != "":
		return publicId, nil
	case keyId != "":
		return repo.LookupWorkerIdByKeyId(ctx, keyId)
	case name != "":
		return server.NewWorkerIdFromScopeAndName(ctx, scope.Global.String(), name)
	}
	return "", nil
}

func (v *workerCallVerifier) verifyWorker(
	ctx context.Context,
	method string,
	req proto.Message,
	named func(*server.Repository) (string, error),
) error {
	repo, err := v.serversRepoFn()
	if err != nil {
		return err
	}
	workerId, err := named(repo)
	if err != nil {
		return err
	}
	if workerId == "" {
		return errors.New("the request names no worker")
	}

	if keyId := cluster.PeerKeyId(ctx); keyId != "" && !cluster.IsRelayedCall(ctx) {
		peerId, err := v.peerWorkerId(ctx, repo, keyId)
		if err != nil {
			return err
		}
		if peerId == workerId {
			return nil
		}
	}

	signerKeyId, err := cluster.CallSignerKeyId(ctx, method, req, v.signingKey)
	if err != nil {
		return err
	}
	signerId, err := repo.LookupWorkerIdByKeyId(ctx, signerKeyId)
	if err != nil {
		return err
	}
	if signerId != workerId {
		return errors.New("the call is signed by another worker")
	}
	return nil
}

// peerWorkerId returns the id of the worker that the key id of a connection
// belongs to, or "" when it belongs to none. When the key is no longer on record
// the worker it was last on record for is returned, if that worker still exists.
func (v *workerCallVerifier) peerWorkerId(ctx context.Context, repo *server.Repository, keyId string) (string, error) {
	id, err := repo.LookupWorkerIdByKeyId(ctx, keyId)
	if err != nil {
		return "", err
	}
	if id != "" {
		if _, ok := v.peers.Load(keyId); !ok {
			w, err := repo.LookupWorker(ctx, id)
			if err != nil {
				return "", err
			}
			if w != nil {
				v.peers.Store(keyId, resolvedPeer{workerId: id, created: w.GetCreateTime().AsTime()})
			}
		}
		return id, nil
	}
	cached, ok := v.peers.Load(keyId)
	if !ok {
		return "", nil
	}
	peer := cached.(resolvedPeer)
	w, err := repo.LookupWorker(ctx, peer.workerId)
	if err != nil {
		return "", err
	}
	if w == nil || !w.GetCreateTime().AsTime().Equal(peer.created) {
		v.peers.Delete(keyId)
		return "", nil
	}
	return peer.workerId, nil
}

func (v *workerCallVerifier) signingKey(ctx context.Context, keyId string) ([]byte, error) {
	storage, err := v.workerAuthRepoFn()
	if err != nil {
		return nil, err
	}
	node, err := types.LoadNodeInformation(ctx, storage, keyId)
	if err != nil {
		return nil, err
	}
	return node.GetCertificatePublicKeyPkix(), nil
}
