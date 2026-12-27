// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

type fakePutClient struct {
	plgpb.StoragePluginServiceClient
	req      *plgpb.PutObjectRequest
	body     string
	checksum []byte
	err      error
}

func (f *fakePutClient) PutObject(_ context.Context, req *plgpb.PutObjectRequest, _ ...grpc.CallOption) (*plgpb.PutObjectResponse, error) {
	f.req = req
	b, err := os.ReadFile(req.GetPath())
	if err != nil {
		return nil, err
	}
	f.body = string(b)
	if f.err != nil {
		return nil, f.err
	}
	sum := f.checksum
	if sum == nil {
		s := sha256.Sum256(b)
		sum = s[:]
	}
	return &plgpb.PutObjectResponse{ChecksumSha_256: sum}, nil
}

func TestPluginBucketOpener(t *testing.T) {
	ctx := context.Background()
	const canary = "CANARYSECRET"
	secrets, err := structpb.NewStruct(map[string]any{"secret_access_key": canary})
	require.NoError(t, err)
	raw, err := proto.Marshal(secrets)
	require.NoError(t, err)
	attrs, err := structpb.NewStruct(map[string]any{"region": "r1"})
	require.NoError(t, err)

	lookup := NewLookupSessionBucketLookup(func(context.Context, string) (*services.LookupSessionResponse, error) {
		return &services.LookupSessionResponse{RecordingBucket: &services.RecordingBucket{
			StorageBucketId: "sb_1", Secret: raw, BucketName: "b", BucketPrefix: "p/",
			StoragePluginId: "pl_1", StoragePluginName: "aws", BucketAttributes: attrs,
		}}, nil
	})
	dir := t.TempDir()
	client := &fakePutClient{}
	clients := map[string]plgpb.StoragePluginServiceClient{"aws": client}
	src := NewSessionBucketSource(lookup, NewPluginBucketOpener(clients, dir))

	bs, err := src.Open(ctx, "s_1")
	require.NoError(t, err)
	assert.NotContains(t, fmt.Sprintf("%v %+v %#v", bs, bs, bs), canary)
	require.NoError(t, bs.Put(ctx, "conn/data.bin", strings.NewReader("recording")))
	assert.Equal(t, "s_1/conn/data.bin", client.req.GetKey())
	assert.Equal(t, "recording", client.body)
	assert.Equal(t, "p/", client.req.GetBucket().GetBucketPrefix())
	assert.Equal(t, "r1", client.req.GetBucket().GetAttributes().GetFields()["region"].GetStringValue())
	assert.Equal(t, canary, client.req.GetBucket().GetSecrets().GetFields()["secret_access_key"].GetStringValue())
	left, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, left, "staged file must be removed")

	for _, rel := range []string{"", ".", "..", "../x", "/abs", "a/../../b", `a\b`} {
		assert.ErrorIs(t, bs.Put(ctx, rel, strings.NewReader("x")), ErrRecordingBucketUnavailable, rel)
	}
	client.err = errors.New(canary)
	err = bs.Put(ctx, "f", strings.NewReader("x"))
	require.ErrorIs(t, err, ErrRecordingBucketUnavailable)
	assert.NotContains(t, err.Error(), canary)
	client.err, client.checksum = nil, []byte("wrong")
	assert.ErrorIs(t, bs.Put(ctx, "f", strings.NewReader("x")), ErrRecordingBucketUnavailable)
	require.NoError(t, bs.Close())
	assert.ErrorIs(t, bs.Put(ctx, "f", strings.NewReader("x")), ErrRecordingBucketUnavailable)

	good := func() SessionBucketRef {
		return SessionBucketRef{
			BucketId: "sb_1", BucketName: "b", SessionId: "s_1", StoragePluginName: "aws",
			Attributes: attrs, Secret: append([]byte(nil), raw...),
		}
	}
	for name, mod := range map[string]func(*SessionBucketRef){
		"unknown plugin": func(r *SessionBucketRef) { r.StoragePluginName = "other" },
		"no attributes":  func(r *SessionBucketRef) { r.Attributes = nil },
		"no secret":      func(r *SessionBucketRef) { r.Secret = nil },
		"bad secret":     func(r *SessionBucketRef) { r.Secret = []byte("\xff" + canary) },
		"no bucket name": func(r *SessionBucketRef) { r.BucketName = "" },
		"bad session id": func(r *SessionBucketRef) { r.SessionId = "../s" },
	} {
		ref := good()
		mod(&ref)
		_, err := NewPluginBucketOpener(clients, dir)(ctx, ref)
		assert.ErrorIs(t, err, ErrRecordingBucketUnavailable, name)
	}
}

// Before the worker has a controller connection every session is refused.
func TestWorkerSessionBucketSourceWithoutConnection(t *testing.T) {
	src := (&Worker{}).sessionBucketSource(func() string { return "w_1" }, func(context.Context, SessionBucketRef) (RecordingBucketSession, error) {
		t.Fatal("opener must not be called")
		return nil, nil
	})
	_, err := src.Open(context.Background(), "s_1")
	assert.ErrorIs(t, err, ErrRecordingBucketUnavailable)
}
