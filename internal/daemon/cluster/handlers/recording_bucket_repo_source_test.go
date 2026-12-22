// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	stderrors "errors"
	"fmt"
	"testing"

	"github.com/hashicorp/boundary/sdk/pbs/plugin"
	storageplugin "github.com/paktek123/hadd/internal/storage/plugin"
	"github.com/paktek123/hadd/internal/storage/plugin/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeBucketReader struct {
	bucket    *storageplugin.StorageBucket
	bucketErr error
	secret    []byte
	secretErr error
	secretHit int
}

func (f *fakeBucketReader) LookupStorageBucket(context.Context, string) (*storageplugin.StorageBucket, error) {
	return f.bucket, f.bucketErr
}

func (f *fakeBucketReader) LookupStorageBucketSecret(context.Context, string) (storageplugin.BucketSecret, error) {
	f.secretHit++
	if f.secretErr != nil {
		return storageplugin.BucketSecret{}, f.secretErr
	}
	return storageplugin.NewBucketSecret(append([]byte(nil), f.secret...)), nil
}

func testBucket() *storageplugin.StorageBucket {
	return &storageplugin.StorageBucket{StorageBucket: &store.StorageBucket{
		PublicId: "sb_1", PluginId: "pl_1", BucketName: "bkt", BucketPrefix: "pre",
	}}
}

func okStates(context.Context, string) (map[string]*plugin.StorageBucketCredentialState, error) {
	return map[string]*plugin.StorageBucketCredentialState{"sb_1": okState()}, nil
}

func TestRepoRecordingBucketSource(t *testing.T) {
	ctx := context.Background()

	t.Run("success", func(t *testing.T) {
		r := &fakeBucketReader{bucket: testBucket(), secret: []byte(canarySecret)}
		src, err := newRepoRecordingBucketSource(ctx, r, okStates, "w_1")
		require.NoError(t, err)
		d, err := src.LookupRecordingBucket(ctx, "sb_1")
		require.NoError(t, err)
		assert.Equal(t, "sb_1", d.BucketId)
		assert.Equal(t, "bkt", d.Name)
		assert.Equal(t, "pre", d.Prefix)
		assert.Equal(t, "pl_1", d.PluginId)
		assert.Equal(t, []byte(canarySecret), d.Secret)
		assert.NotNil(t, d.State)
	})

	t.Run("not configured", func(t *testing.T) {
		_, err := newRepoRecordingBucketSource(ctx, nil, okStates, "w_1")
		require.Error(t, err)
		_, err = newRepoRecordingBucketSource(ctx, &fakeBucketReader{}, nil, "w_1")
		require.Error(t, err)
		_, err = newRepoRecordingBucketSource(ctx, &fakeBucketReader{}, okStates, "")
		require.Error(t, err)
	})

	t.Run("missing bucket id", func(t *testing.T) {
		src, _ := newRepoRecordingBucketSource(ctx, &fakeBucketReader{}, okStates, "w_1")
		_, err := src.LookupRecordingBucket(ctx, "")
		require.Error(t, err)
	})

	failures := map[string]*fakeBucketReader{
		"bucket error": {bucketErr: stderrors.New("db " + canarySecret)},
		"secret error": {bucket: testBucket(), secretErr: stderrors.New("kms " + canarySecret)},
		"empty secret": {bucket: testBucket()},
		"nil bucket":   {},
	}
	for name, r := range failures {
		t.Run(name, func(t *testing.T) {
			src, _ := newRepoRecordingBucketSource(ctx, r, okStates, "w_1")
			d, err := src.LookupRecordingBucket(ctx, "sb_1")
			require.Error(t, err)
			assert.Nil(t, d)
			assert.NotContains(t, fmt.Sprint(err), canarySecret)
		})
	}

	t.Run("state error never reads secret", func(t *testing.T) {
		r := &fakeBucketReader{bucket: testBucket(), secret: []byte(canarySecret)}
		src, _ := newRepoRecordingBucketSource(ctx, r, func(context.Context, string) (map[string]*plugin.StorageBucketCredentialState, error) {
			return nil, stderrors.New("boom")
		}, "w_1")
		_, err := src.LookupRecordingBucket(ctx, "sb_1")
		require.Error(t, err)
		assert.Zero(t, r.secretHit)
	})

	t.Run("no state for bucket is refused by the gate", func(t *testing.T) {
		r := &fakeBucketReader{bucket: testBucket(), secret: []byte(canarySecret)}
		src, _ := newRepoRecordingBucketSource(ctx, r, func(context.Context, string) (map[string]*plugin.StorageBucketCredentialState, error) {
			return map[string]*plugin.StorageBucketCredentialState{}, nil
		}, "w_1")
		in := allowedInput()
		in.BucketState = okState()
		got, err := recordingBucketForWorker(ctx, in, src)
		require.NoError(t, err)
		assert.Nil(t, got, "worker reported no state: credential must not be handed out")
	})

	t.Run("end to end through the gate", func(t *testing.T) {
		r := &fakeBucketReader{bucket: testBucket(), secret: []byte(canarySecret)}
		src, _ := newRepoRecordingBucketSource(ctx, r, okStates, "w_1")
		got, err := recordingBucketForWorker(ctx, allowedInput(), src)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, []byte(canarySecret), got.GetSecret())
	})
}
