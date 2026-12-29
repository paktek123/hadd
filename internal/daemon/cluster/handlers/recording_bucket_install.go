// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	"github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/hashicorp/go-bexpr"
	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/storage/endpointlist"
	"github.com/paktek123/hadd/internal/target"
)

// SetRecordingBucketRepos makes LookupSession read the recording bucket from
// stored state. It is called once, before the service is registered. Missing
// factories leave the default, which returns no bucket. A bucket with a custom
// endpoint_url is given to a worker only if endpoints lists it.
func (ws *workerServiceServer) SetRecordingBucketRepos(targets target.RepositoryFactory, buckets common.PluginStorageBucketRepoFactory, plugins common.PluginRepoFactory, endpoints endpointlist.List) {
	if targets == nil || buckets == nil || plugins == nil || ws.sessionRepoFn == nil || ws.serversRepoFn == nil {
		return
	}
	states := func(ctx context.Context, workerId string) (map[string]*plugin.StorageBucketCredentialState, error) {
		repo, err := ws.serversRepoFn()
		if err != nil {
			return nil, err
		}
		return repo.ListWorkerStorageBucketCredentialState(ctx, workerId)
	}
	d := recordingBucketDeps{
		states: states,
		onlyWorker: func(ctx context.Context, sessionId, workerId string) (bool, error) {
			repo, err := ws.sessionRepoFn()
			if err != nil {
				return false, err
			}
			return repo.ConnectionsOnlyOnWorker(ctx, sessionId, workerId)
		},
		matches: func(ctx context.Context, bucketId, workerId string) (bool, error) {
			bucketRepo, err := buckets()
			if err != nil {
				return false, err
			}
			sb, err := bucketRepo.LookupStorageBucket(ctx, bucketId)
			if err != nil {
				return false, err
			}
			serversRepo, err := ws.serversRepoFn()
			if err != nil {
				return false, err
			}
			w, err := serversRepo.LookupWorker(ctx, workerId)
			if err != nil || w == nil {
				return false, err
			}
			return workerMatchesBucketFilter(sb.GetWorkerFilter(), w), nil
		},
		target: func(ctx context.Context, id string) (target.Target, error) {
			repo, err := targets()
			if err != nil {
				return nil, err
			}
			return repo.LookupTarget(ctx, id)
		},
		source: func(ctx context.Context, workerId string) (recordingBucketSource, error) {
			repo, err := buckets()
			if err != nil {
				return nil, err
			}
			pluginRepo, err := plugins()
			if err != nil {
				return nil, err
			}
			src, err := newRepoRecordingBucketSource(ctx, repo, pluginRepo, states, workerId, endpoints)
			if err != nil {
				return nil, err
			}
			return src, nil
		},
	}
	d.session = ws.lookupStoredSession
	ws.recordingBucketFn = d.lookup
}

func (ws *workerServiceServer) lookupStoredSession(ctx context.Context, sessionId string) (*session.Session, error) {
	repo, err := ws.sessionRepoFn()
	if err != nil {
		return nil, err
	}
	s, _, err := repo.LookupSession(ctx, sessionId)
	return s, err
}

// workerMatchesBucketFilter reports whether the worker matches the filter. An
// empty or invalid filter, and one that can not be evaluated, match nothing.
func workerMatchesBucketFilter(filter string, w *server.Worker) bool {
	if filter == "" || w == nil {
		return false
	}
	eval, err := bexpr.CreateEvaluator(filter)
	if err != nil {
		return false
	}
	ok, err := eval.Evaluate(map[string]any{"name": w.GetName(), "tags": w.CanonicalTags()})
	return err == nil && ok
}
