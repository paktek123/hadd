// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	"github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
)

// SetRecordingBucketRepos makes LookupSession read the recording bucket from
// stored state. It is called once, before the service is registered. Missing
// factories leave the default, which returns no bucket.
func (ws *workerServiceServer) SetRecordingBucketRepos(targets target.RepositoryFactory, buckets common.PluginStorageBucketRepoFactory, plugins common.PluginRepoFactory) {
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
			src, err := newRepoRecordingBucketSource(ctx, repo, pluginRepo, states, workerId)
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
