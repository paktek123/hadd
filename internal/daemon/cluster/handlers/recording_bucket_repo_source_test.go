// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	stderrors "errors"
	"fmt"
	"testing"

	"github.com/hashicorp/boundary/sdk/pbs/plugin"
	pluginrepo "github.com/paktek123/hadd/internal/plugin"
	storageplugin "github.com/paktek123/hadd/internal/storage/plugin"
	"github.com/paktek123/hadd/internal/storage/plugin/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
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

type fakePluginReader struct {
	plugin *pluginrepo.Plugin
	err    error
}

func (f *fakePluginReader) LookupPlugin(context.Context, string, ...pluginrepo.Option) (*pluginrepo.Plugin, error) {
	return f.plugin, f.err
}

func okPlugins() *fakePluginReader {
	p := pluginrepo.NewPlugin()
	p.PublicId, p.Name = "pl_1", "aws"
	return &fakePluginReader{plugin: p}
}

func TestRepoRecordingBucketSource(t *testing.T) {
	ctx := context.Background()

	t.Run("success", func(t *testing.T) {
		r := &fakeBucketReader{bucket: testBucket(), secret: []byte(canarySecret)}
		src, err := newRepoRecordingBucketSource(ctx, r, okPlugins(), okStates, "w_1")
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
		_, err := newRepoRecordingBucketSource(ctx, nil, okPlugins(), okStates, "w_1")
		require.Error(t, err)
		_, err = newRepoRecordingBucketSource(ctx, &fakeBucketReader{}, okPlugins(), nil, "w_1")
		require.Error(t, err)
		_, err = newRepoRecordingBucketSource(ctx, &fakeBucketReader{}, okPlugins(), okStates, "")
		require.Error(t, err)
	})

	t.Run("missing plugin reader", func(t *testing.T) {
		_, err := newRepoRecordingBucketSource(ctx, &fakeBucketReader{}, nil, okStates, "w_1")
		require.Error(t, err)
	})

	t.Run("plugin name and attributes are sent without the secret", func(t *testing.T) {
		attrs, err := structpb.NewStruct(map[string]any{"region": "eu-west-1"})
		require.NoError(t, err)
		b := testBucket()
		b.Attributes, err = proto.Marshal(attrs)
		require.NoError(t, err)
		secrets, err := structpb.NewStruct(map[string]any{"secret_access_key": canarySecret})
		require.NoError(t, err)
		encoded, err := proto.Marshal(secrets)
		require.NoError(t, err)
		src, err := newRepoRecordingBucketSource(ctx, &fakeBucketReader{bucket: b, secret: encoded}, okPlugins(), okStates, "w_1")
		require.NoError(t, err)
		got, err := recordingBucketForWorker(ctx, allowedInput(), src)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, "aws", got.GetStoragePluginName())
		assert.Equal(t, "eu-west-1", got.GetBucketAttributes().GetFields()["region"].GetStringValue())
		assert.NotContains(t, got.GetBucketAttributes().String(), canarySecret)
		// The secret is the marshalled Struct, as the proto comment says.
		decoded := &structpb.Struct{}
		require.NoError(t, proto.Unmarshal(got.GetSecret(), decoded))
		assert.True(t, proto.Equal(secrets, decoded))
	})

	t.Run("unusable plugin or attributes refuse before the secret is read", func(t *testing.T) {
		unnamed := okPlugins()
		unnamed.plugin.Name = ""
		other := okPlugins()
		other.plugin.PublicId = "pl_2"
		garbled := testBucket()
		garbled.Attributes = []byte{0xff, 0xff}
		cases := map[string]struct {
			bucket  *storageplugin.StorageBucket
			plugins *fakePluginReader
		}{
			"lookup error":          {testBucket(), &fakePluginReader{err: stderrors.New("db " + canarySecret)}},
			"not found":             {testBucket(), &fakePluginReader{}},
			"no name":               {testBucket(), unnamed},
			"wrong plugin":          {testBucket(), other},
			"unreadable attributes": {garbled, okPlugins()},
		}
		for name, c := range cases {
			t.Run(name, func(t *testing.T) {
				r := &fakeBucketReader{bucket: c.bucket, secret: []byte(canarySecret)}
				src, err := newRepoRecordingBucketSource(ctx, r, c.plugins, okStates, "w_1")
				require.NoError(t, err)
				got, err := recordingBucketForWorker(ctx, allowedInput(), src)
				require.Error(t, err)
				assert.Nil(t, got)
				assert.NotContains(t, err.Error(), canarySecret)
				assert.Zero(t, r.secretHit)
			})
		}
	})

	t.Run("missing bucket id", func(t *testing.T) {
		src, _ := newRepoRecordingBucketSource(ctx, &fakeBucketReader{}, okPlugins(), okStates, "w_1")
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
			src, _ := newRepoRecordingBucketSource(ctx, r, okPlugins(), okStates, "w_1")
			d, err := src.LookupRecordingBucket(ctx, "sb_1")
			require.Error(t, err)
			assert.Nil(t, d)
			assert.NotContains(t, fmt.Sprint(err), canarySecret)
		})
	}

	t.Run("state error never reads secret", func(t *testing.T) {
		r := &fakeBucketReader{bucket: testBucket(), secret: []byte(canarySecret)}
		src, _ := newRepoRecordingBucketSource(ctx, r, okPlugins(), func(context.Context, string) (map[string]*plugin.StorageBucketCredentialState, error) {
			return nil, stderrors.New("boom")
		}, "w_1")
		_, err := src.LookupRecordingBucket(ctx, "sb_1")
		require.Error(t, err)
		assert.Zero(t, r.secretHit)
	})

	t.Run("no state for bucket is refused by the gate", func(t *testing.T) {
		r := &fakeBucketReader{bucket: testBucket(), secret: []byte(canarySecret)}
		src, _ := newRepoRecordingBucketSource(ctx, r, okPlugins(), func(context.Context, string) (map[string]*plugin.StorageBucketCredentialState, error) {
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
		src, _ := newRepoRecordingBucketSource(ctx, r, okPlugins(), okStates, "w_1")
		got, err := recordingBucketForWorker(ctx, allowedInput(), src)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, []byte(canarySecret), got.GetSecret())
	})
}
