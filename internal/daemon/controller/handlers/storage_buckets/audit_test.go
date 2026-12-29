// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package storage_buckets_test

import (
	"context"
	"encoding/json"
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/storagebuckets"
	"github.com/hashicorp/eventlogger"
	"github.com/hashicorp/eventlogger/filters/encrypt"
	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/hashicorp/go-kms-wrapping/v2/aead"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

// The secrets field of the API message is tagged public, so make sure the audit
// filter still redacts the values inside it.
func TestAuditRedactsSecrets(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	wrapper := aead.NewWrapper()
	_, err := wrapper.SetConfig(ctx, wrapping.WithKeyId("k"))
	require.NoError(t, err)
	require.NoError(t, wrapper.SetAesGcmKeyBytes(make([]byte, 32)))
	filter := &encrypt.Filter{Wrapper: wrapper, HmacSalt: []byte("salt"), HmacInfo: []byte("info")}

	secrets, err := structpb.NewStruct(map[string]any{
		"secret_access_key": "canary",
		"nested":            map[string]any{"k": "canary"},
		"list":              []any{"canary"},
	})
	require.NoError(t, err)
	item := &pb.StorageBucket{Secrets: secrets}
	for _, payload := range []any{
		&pbs.CreateStorageBucketRequest{Item: item},
		&pbs.UpdateStorageBucketRequest{Item: item},
	} {
		got, err := filter.Process(ctx, &eventlogger.Event{Payload: payload})
		require.NoError(t, err)
		b, err := json.Marshal(got.Payload)
		require.NoError(t, err)
		assert.Contains(t, string(b), "secret_access_key")
		assert.NotContains(t, string(b), "canary")
	}
}
