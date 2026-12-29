// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	nodee "github.com/hashicorp/nodeenrollment"
	"github.com/hashicorp/nodeenrollment/storage/inmem"
	"github.com/hashicorp/nodeenrollment/types"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

const testSignedMethod = "/controller.servers.services.v1.SessionService/LookupSession"

func TestWorkerCallSignature(t *testing.T) {
	ctx := context.Background()
	newCreds := func(t *testing.T) (*types.NodeCredentials, string) {
		s, err := inmem.New(ctx)
		require.NoError(t, err)
		c, err := types.NewNodeCredentials(ctx, s)
		require.NoError(t, err)
		id, err := nodee.KeyIdFromPkix(c.CertificatePublicKeyPkix)
		require.NoError(t, err)
		return c, id
	}
	creds, keyId := newCreds(t)
	other, _ := newCreds(t)
	load := func(c *types.NodeCredentials) func(context.Context, string) ([]byte, error) {
		return func(_ context.Context, id string) ([]byte, error) {
			if id != keyId {
				return nil, errors.New("not found")
			}
			return c.CertificatePublicKeyPkix, nil
		}
	}
	// send runs the interceptor and returns the context that a server would have.
	send := func(t *testing.T, ctx context.Context, c *types.NodeCredentials, method string, req any) context.Context {
		t.Helper()
		var sent metadata.MD
		icpt := SignWorkerCalls(
			func(context.Context) (*types.NodeCredentials, error) { return c, nil },
			func(_ context.Context, err error) { t.Log(err) },
		)
		require.NoError(t, icpt(ctx, method, req, nil, nil,
			func(ctx context.Context, _ string, _, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
				sent, _ = metadata.FromOutgoingContext(ctx)
				return nil
			}))
		return metadata.NewIncomingContext(context.Background(), sent)
	}
	req := &pbs.LookupSessionRequest{SessionId: "s_1", WorkerId: "w_1"}
	signed := send(t, ctx, creds, testSignedMethod, req)

	got, err := CallSignerKeyId(signed, testSignedMethod, req, load(creds))
	require.NoError(t, err)
	assert.Equal(t, keyId, got)

	t.Run("another request", func(t *testing.T) {
		_, err := CallSignerKeyId(signed, testSignedMethod, &pbs.LookupSessionRequest{SessionId: "s_1", WorkerId: "w_2"}, load(creds))
		assert.ErrorContains(t, err, "does not verify")
	})
	t.Run("another method", func(t *testing.T) {
		_, err := CallSignerKeyId(signed, "/controller.servers.services.v1.SessionService/CancelSession", req, load(creds))
		assert.ErrorContains(t, err, "does not verify")
	})
	t.Run("another key", func(t *testing.T) {
		_, err := CallSignerKeyId(signed, testSignedMethod, req, load(other))
		assert.ErrorContains(t, err, "does not verify")
	})
	t.Run("old signature", func(t *testing.T) {
		md, _ := metadata.FromIncomingContext(signed)
		var sig callSignature
		require.NoError(t, json.Unmarshal([]byte(md.Get(callSignatureHeader)[0]), &sig))
		sig.Time = time.Now().Add(-CallSignatureMaxSkew - time.Minute).Unix()
		b, err := json.Marshal(sig)
		require.NoError(t, err)
		old := metadata.NewIncomingContext(ctx, metadata.Pairs(callSignatureHeader, string(b)))
		_, err = CallSignerKeyId(old, testSignedMethod, req, load(creds))
		assert.ErrorContains(t, err, "too far")
	})
	t.Run("not signed", func(t *testing.T) {
		_, err := CallSignerKeyId(ctx, testSignedMethod, req, load(creds))
		assert.ErrorContains(t, err, "not signed")
	})
	t.Run("a relayed call keeps its signature", func(t *testing.T) {
		relayed := send(t, signed, other, testSignedMethod, req)
		assert.True(t, IsRelayedCall(relayed))
		assert.False(t, IsRelayedCall(signed), "a worker's own call")
		got, err := CallSignerKeyId(relayed, testSignedMethod, req, load(creds))
		require.NoError(t, err)
		assert.Equal(t, keyId, got)
	})
	t.Run("a relayed unsigned call is not signed by the relay", func(t *testing.T) {
		relayed := send(t, metadata.NewIncomingContext(ctx, metadata.MD{}), creds, testSignedMethod, req)
		assert.True(t, IsRelayedCall(relayed))
		_, err := CallSignerKeyId(relayed, testSignedMethod, req, load(creds))
		assert.ErrorContains(t, err, "not signed")
	})
	t.Run("another service", func(t *testing.T) {
		out := send(t, ctx, creds, "/controller.servers.services.v1.UpstreamMessageService/UpstreamMessage", req)
		_, err := CallSignerKeyId(out, testSignedMethod, req, load(creds))
		assert.ErrorContains(t, err, "not signed")
	})
}
