// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	"github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/paktek123/hadd/internal/errors"
	storageplugin "github.com/paktek123/hadd/internal/storage/plugin"
)

// storageBucketReader is the part of the storage plugin repository the
// repository-backed source needs.
type storageBucketReader interface {
	LookupStorageBucket(ctx context.Context, id string) (*storageplugin.StorageBucket, error)
	LookupStorageBucketSecret(ctx context.Context, id string) (storageplugin.BucketSecret, error)
}

// workerBucketStateLister returns the storage bucket credential states the
// given worker last reported, keyed by storage bucket id.
type workerBucketStateLister func(ctx context.Context, workerId string) (map[string]*plugin.StorageBucketCredentialState, error)

// repoRecordingBucketSource is a recordingBucketSource backed by the storage
// bucket repository. It is built per LookupSession call for the requesting
// worker, so the credential state it reports is that worker's own.
type repoRecordingBucketSource struct {
	buckets  storageBucketReader
	states   workerBucketStateLister
	workerId string
}

// newRepoRecordingBucketSource returns a source for the given worker. Missing
// dependencies or an empty worker id yield an error so callers fail closed.
func newRepoRecordingBucketSource(ctx context.Context, buckets storageBucketReader, states workerBucketStateLister, workerId string) (*repoRecordingBucketSource, error) {
	const op = "handlers.newRepoRecordingBucketSource"
	if buckets == nil || states == nil || workerId == "" {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "recording bucket source is not configured")
	}
	return &repoRecordingBucketSource{buckets: buckets, states: states, workerId: workerId}, nil
}

// LookupRecordingBucket reads the bucket descriptor, the worker's credential
// state and the decrypted secret, in that order, so the secret is only read
// once the bucket exists. Every failure returns a fixed error that carries no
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
		BucketId: sb.GetPublicId(),
		Name:     sb.GetBucketName(),
		Prefix:   sb.GetBucketPrefix(),
		PluginId: sb.GetPluginId(),
		State:    states[bucketId],
		Secret:   out,
	}, nil
}
