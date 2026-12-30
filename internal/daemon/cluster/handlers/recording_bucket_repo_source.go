// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	"github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	pluginrepo "github.com/paktek123/hadd/internal/plugin"
	"github.com/paktek123/hadd/internal/storage/endpointlist"
	storageplugin "github.com/paktek123/hadd/internal/storage/plugin"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

// storageBucketReader is the part of the storage plugin repository the
// repository-backed source needs.
type storageBucketReader interface {
	LookupStorageBucket(ctx context.Context, id string) (*storageplugin.StorageBucket, error)
	LookupStorageBucketSecret(ctx context.Context, id string) (storageplugin.BucketSecret, error)
}

// storagePluginReader is the part of the plugin repository the
// repository-backed source needs.
type storagePluginReader interface {
	LookupPlugin(ctx context.Context, id string, opt ...pluginrepo.Option) (*pluginrepo.Plugin, error)
}

// workerBucketStateLister returns the storage bucket credential states the
// given worker last reported, keyed by storage bucket id.
type workerBucketStateLister func(ctx context.Context, workerId string) (map[string]*plugin.StorageBucketCredentialState, error)

// repoRecordingBucketSource is a recordingBucketSource backed by the storage
// bucket repository. It is built per LookupSession call for the requesting
// worker, so the credential state it reports is that worker's own.
type repoRecordingBucketSource struct {
	buckets  storageBucketReader
	plugins  storagePluginReader
	states   workerBucketStateLister
	workerId string
	// endpoints are the custom endpoint_url addresses a worker may be given
	// the key of. The zero value allows none.
	endpoints endpointlist.List
}

// newRepoRecordingBucketSource returns a source for the given worker. Missing
// dependencies or an empty worker id yield an error so callers fail closed.
func newRepoRecordingBucketSource(ctx context.Context, buckets storageBucketReader, plugins storagePluginReader, states workerBucketStateLister, workerId string, endpoints endpointlist.List) (*repoRecordingBucketSource, error) {
	const op = "handlers.newRepoRecordingBucketSource"
	if buckets == nil || plugins == nil || states == nil || workerId == "" {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "recording bucket source is not configured")
	}
	return &repoRecordingBucketSource{buckets: buckets, plugins: plugins, states: states, workerId: workerId, endpoints: endpoints}, nil
}

// LookupRecordingBucket reads the bucket descriptor, the worker's credential
// state, its plugin name and attributes, checks its endpoint, and reads the decrypted secret, in that
// order, so the secret is only read once everything else is usable. Every failure returns a fixed error that carries no
// bucket or secret data; recordingBucketForWorker drops it anyway.
func (s *repoRecordingBucketSource) LookupRecordingBucket(ctx context.Context, bucketId string) (*RecordingBucketData, error) {
	const op = "handlers.(*repoRecordingBucketSource).LookupRecordingBucket"
	if bucketId == "" {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "missing storage bucket id")
	}
	sb, err := s.buckets.LookupStorageBucket(ctx, bucketId)
	if err != nil || sb == nil || sb.StorageBucket == nil {
		return nil, errors.New(ctx, errors.RecordNotFound, op, "storage bucket could not be read")
	}
	states, err := s.states(ctx, s.workerId)
	if err != nil {
		return nil, errors.New(ctx, errors.Internal, op, "storage bucket state could not be read")
	}
	p, err := s.plugins.LookupPlugin(ctx, sb.GetPluginId())
	if err != nil || p == nil || p.Plugin == nil || p.GetPublicId() != sb.GetPluginId() || p.GetName() == "" {
		return nil, errors.New(ctx, errors.Internal, op, "storage plugin could not be read")
	}
	attrs := &structpb.Struct{}
	if err := proto.Unmarshal(sb.GetAttributes(), attrs); err != nil {
		return nil, errors.New(ctx, errors.Internal, op, "storage bucket attributes could not be read")
	}
	// The worker calls the endpoint with the key, so it has to be listed too.
	if err := s.endpoints.Check(attrs); err != nil {
		event.WriteSysEvent(ctx, op, "recording bucket key refused: the endpoint_url is not in storage_bucket_allowed_endpoints", "storage_bucket_id", bucketId, "worker_id", s.workerId)
		return nil, errors.New(ctx, errors.InvalidParameter, op, "storage bucket endpoint is not allowed")
	}
	secret, err := s.buckets.LookupStorageBucketSecret(ctx, bucketId)
	if err != nil {
		return nil, errors.New(ctx, errors.Internal, op, "storage bucket secret could not be read")
	}
	defer secret.Release()
	if secret.IsEmpty() {
		return nil, errors.New(ctx, errors.Internal, op, "storage bucket secret could not be read")
	}
	out := make([]byte, len(secret.Bytes()))
	copy(out, secret.Bytes())
	return &RecordingBucketData{
		BucketId:   sb.GetPublicId(),
		Name:       sb.GetBucketName(),
		Prefix:     sb.GetBucketPrefix(),
		PluginId:   sb.GetPluginId(),
		PluginName: p.GetName(),
		Attributes: attrs,
		State:      states[bucketId],
		Secret:     out,
	}, nil
}
