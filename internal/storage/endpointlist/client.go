// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package endpointlist

import (
	"context"

	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"google.golang.org/grpc"
)

// client does not embed the wrapped client, so that a method added to the
// interface does not reach the plugin unchecked.
type client struct {
	plg  plgpb.StoragePluginServiceClient
	list List
}

// Wrap returns a client that only passes on requests that connect to the
// bucket's endpoint when the list allows that endpoint.
func Wrap(plg plgpb.StoragePluginServiceClient, list List) plgpb.StoragePluginServiceClient {
	return &client{plg: plg, list: list}
}

// NormalizeStorageBucketData only rewrites attributes.
func (c *client) NormalizeStorageBucketData(ctx context.Context, in *plgpb.NormalizeStorageBucketDataRequest, opts ...grpc.CallOption) (*plgpb.NormalizeStorageBucketDataResponse, error) {
	return c.plg.NormalizeStorageBucketData(ctx, in, opts...)
}

func (c *client) OnCreateStorageBucket(ctx context.Context, in *plgpb.OnCreateStorageBucketRequest, opts ...grpc.CallOption) (*plgpb.OnCreateStorageBucketResponse, error) {
	if err := c.list.checkBucket(in.GetBucket() != nil, in.GetBucket()); err != nil {
		return nil, err
	}
	return c.plg.OnCreateStorageBucket(ctx, in, opts...)
}

// OnUpdateStorageBucket checks the new bucket only: the plugin connects to
// that one, so a bucket can be moved off an address that is no longer listed.
func (c *client) OnUpdateStorageBucket(ctx context.Context, in *plgpb.OnUpdateStorageBucketRequest, opts ...grpc.CallOption) (*plgpb.OnUpdateStorageBucketResponse, error) {
	if err := c.list.checkBucket(in.GetNewBucket() != nil, in.GetNewBucket()); err != nil {
		return nil, err
	}
	return c.plg.OnUpdateStorageBucket(ctx, in, opts...)
}

// OnDeleteStorageBucket does not connect to the bucket's endpoint: the plugin
// only removes a key it created, through AWS IAM. It is passed on so that such
// a bucket can be deleted.
func (c *client) OnDeleteStorageBucket(ctx context.Context, in *plgpb.OnDeleteStorageBucketRequest, opts ...grpc.CallOption) (*plgpb.OnDeleteStorageBucketResponse, error) {
	return c.plg.OnDeleteStorageBucket(ctx, in, opts...)
}

func (c *client) HeadObject(ctx context.Context, in *plgpb.HeadObjectRequest, opts ...grpc.CallOption) (*plgpb.HeadObjectResponse, error) {
	if err := c.list.checkBucket(in.GetBucket() != nil, in.GetBucket()); err != nil {
		return nil, err
	}
	return c.plg.HeadObject(ctx, in, opts...)
}

func (c *client) ValidatePermissions(ctx context.Context, in *plgpb.ValidatePermissionsRequest, opts ...grpc.CallOption) (*plgpb.ValidatePermissionsResponse, error) {
	if err := c.list.checkBucket(in.GetBucket() != nil, in.GetBucket()); err != nil {
		return nil, err
	}
	return c.plg.ValidatePermissions(ctx, in, opts...)
}

func (c *client) GetObject(ctx context.Context, in *plgpb.GetObjectRequest, opts ...grpc.CallOption) (plgpb.StoragePluginService_GetObjectClient, error) {
	if err := c.list.checkBucket(in.GetBucket() != nil, in.GetBucket()); err != nil {
		return nil, err
	}
	return c.plg.GetObject(ctx, in, opts...)
}

func (c *client) PutObject(ctx context.Context, in *plgpb.PutObjectRequest, opts ...grpc.CallOption) (*plgpb.PutObjectResponse, error) {
	if err := c.list.checkBucket(in.GetBucket() != nil, in.GetBucket()); err != nil {
		return nil, err
	}
	return c.plg.PutObject(ctx, in, opts...)
}

func (c *client) DeleteObjects(ctx context.Context, in *plgpb.DeleteObjectsRequest, opts ...grpc.CallOption) (*plgpb.DeleteObjectsResponse, error) {
	if err := c.list.checkBucket(in.GetBucket() != nil, in.GetBucket()); err != nil {
		return nil, err
	}
	return c.plg.DeleteObjects(ctx, in, opts...)
}

func (c *client) ListObjects(ctx context.Context, in *plgpb.ListObjectsRequest, opts ...grpc.CallOption) (*plgpb.ListObjectsResponse, error) {
	if err := c.list.checkBucket(in.GetBucket() != nil, in.GetBucket()); err != nil {
		return nil, err
	}
	return c.plg.ListObjects(ctx, in, opts...)
}
