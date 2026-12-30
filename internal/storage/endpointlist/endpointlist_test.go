// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package endpointlist

import (
	"context"
	"testing"

	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/storagebuckets"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestParse(t *testing.T) {
	t.Parallel()
	_, err := Parse([]string{"https://s3.example.com", "http://10.0.0.1:9000/", "https://[FD00::1]:9000"})
	require.NoError(t, err)
	for _, bad := range []string{
		"", "s3.example.com", "ftp://s3.example.com", "https://", "https://u@s3.example.com",
		"https://s3.example.com/path", "https://s3.example.com?a=1", "https://s3.example.com?",
		"https://s3.example.com#", "https://s3.example.com:", "https://*.example.com", "https:s3.example.com",
	} {
		_, err := Parse([]string{bad})
		assert.Error(t, err, bad)
	}
}

func bucket(t *testing.T, endpoint any) *storagebuckets.StorageBucket {
	t.Helper()
	m := map[string]any{"region": "a"}
	if endpoint != "absent" {
		m["endpoint_url"] = endpoint
	}
	s, err := structpb.NewStruct(m)
	require.NoError(t, err)
	return &storagebuckets.StorageBucket{Attributes: s}
}

func TestCheck(t *testing.T) {
	t.Parallel()
	l, err := Parse([]string{"https://s3.example.com", "http://10.0.0.1:9000", "https://[fd00::1]:9000"})
	require.NoError(t, err)
	for _, ok := range []any{
		"absent", nil, "https://s3.example.com", "HTTPS://S3.Example.com:443/",
		"http://10.0.0.1:9000", "https://[FD00:0::1]:9000",
	} {
		assert.NoError(t, l.Check(bucket(t, ok).GetAttributes()), "%v", ok)
		if ok == "absent" || ok == nil {
			assert.NoError(t, List{}.Check(bucket(t, ok).GetAttributes()), "default AWS endpoints need no entry")
		}
	}
	for _, bad := range []any{
		"", true, 1, "http://s3.example.com", "https://s3.example.com:8443", "https://a.s3.example.com",
		"https://s3.example.com.evil.test", "https://s3.example.com.", "https://s3.example.com@evil.test",
		"https://evil.test/?https://s3.example.com", "https://s3.example.com/path", "s3.example.com",
		"http://10.0.0.1", "http://169.254.169.254",
	} {
		assert.ErrorIs(t, l.Check(bucket(t, bad).GetAttributes()), ErrNotAllowed, "%v", bad)
	}
	assert.ErrorIs(t, List{}.Check(bucket(t, "https://s3.example.com").GetAttributes()), ErrNotAllowed)
}

type countingPlugin struct {
	plgpb.StoragePluginServiceClient
	calls int
}

func (c *countingPlugin) OnCreateStorageBucket(context.Context, *plgpb.OnCreateStorageBucketRequest, ...grpc.CallOption) (*plgpb.OnCreateStorageBucketResponse, error) {
	c.calls++
	return nil, nil
}

func (c *countingPlugin) OnUpdateStorageBucket(context.Context, *plgpb.OnUpdateStorageBucketRequest, ...grpc.CallOption) (*plgpb.OnUpdateStorageBucketResponse, error) {
	c.calls++
	return nil, nil
}

func (c *countingPlugin) OnDeleteStorageBucket(context.Context, *plgpb.OnDeleteStorageBucketRequest, ...grpc.CallOption) (*plgpb.OnDeleteStorageBucketResponse, error) {
	c.calls++
	return nil, nil
}

// The wrapped plugin has no other method, so a refused request that reached it
// would panic.
func TestWrap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	plg := &countingPlugin{}
	c := Wrap(plg, List{})
	bad, good := bucket(t, "https://s3.example.com"), bucket(t, "absent")

	refused := []func() error{
		func() error {
			_, err := c.OnCreateStorageBucket(ctx, &plgpb.OnCreateStorageBucketRequest{Bucket: bad})
			return err
		},
		func() error {
			_, err := c.OnCreateStorageBucket(ctx, &plgpb.OnCreateStorageBucketRequest{})
			return err
		},
		func() error {
			_, err := c.OnUpdateStorageBucket(ctx, &plgpb.OnUpdateStorageBucketRequest{CurrentBucket: good, NewBucket: bad})
			return err
		},
		func() error {
			_, err := c.HeadObject(ctx, &plgpb.HeadObjectRequest{Bucket: bad})
			return err
		},
		func() error {
			_, err := c.ValidatePermissions(ctx, &plgpb.ValidatePermissionsRequest{Bucket: bad})
			return err
		},
		func() error {
			_, err := c.GetObject(ctx, &plgpb.GetObjectRequest{Bucket: bad})
			return err
		},
		func() error {
			_, err := c.PutObject(ctx, &plgpb.PutObjectRequest{Bucket: bad})
			return err
		},
		func() error {
			_, err := c.DeleteObjects(ctx, &plgpb.DeleteObjectsRequest{Bucket: bad})
			return err
		},
		func() error {
			_, err := c.ListObjects(ctx, &plgpb.ListObjectsRequest{Bucket: bad})
			return err
		},
	}
	for i, f := range refused {
		assert.ErrorIs(t, f(), ErrNotAllowed, i)
	}
	assert.Zero(t, plg.calls)

	_, err := c.OnCreateStorageBucket(ctx, &plgpb.OnCreateStorageBucketRequest{Bucket: good})
	require.NoError(t, err)
	_, err = c.OnUpdateStorageBucket(ctx, &plgpb.OnUpdateStorageBucketRequest{CurrentBucket: bad, NewBucket: good})
	require.NoError(t, err, "a bucket can be moved off an address that is not listed")
	_, err = c.OnDeleteStorageBucket(ctx, &plgpb.OnDeleteStorageBucketRequest{Bucket: bad})
	require.NoError(t, err)
	assert.Equal(t, 3, plg.calls)
}
