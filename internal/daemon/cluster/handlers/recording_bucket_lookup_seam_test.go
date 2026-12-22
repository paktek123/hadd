// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	stderrors "errors"
	"testing"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLookupSessionRecordingBucket(t *testing.T) {
	ctx := context.Background()

	t.Run("default returns nothing", func(t *testing.T) {
		rb, err := lookupSessionRecordingBucket(ctx, sessionRecordingBucketFn, "s_1", "w_1")
		require.NoError(t, err)
		assert.Nil(t, rb)
	})
	t.Run("nil fn returns nothing", func(t *testing.T) {
		rb, err := lookupSessionRecordingBucket(ctx, nil, "s_1", "w_1")
		require.NoError(t, err)
		assert.Nil(t, rb)
	})
	t.Run("passes session and worker and returns the bucket", func(t *testing.T) {
		var gotS, gotW string
		want := &pbs.RecordingBucket{StorageBucketId: "sb_1"}
		rb, err := lookupSessionRecordingBucket(ctx, func(_ context.Context, s, w string) (*pbs.RecordingBucket, error) {
			gotS, gotW = s, w
			return want, nil
		}, "s_1", "w_1")
		require.NoError(t, err)
		assert.Same(t, want, rb)
		assert.Equal(t, "s_1", gotS)
		assert.Equal(t, "w_1", gotW)
	})
	t.Run("error is fixed and carries no cause", func(t *testing.T) {
		rb, err := lookupSessionRecordingBucket(ctx, func(context.Context, string, string) (*pbs.RecordingBucket, error) {
			return &pbs.RecordingBucket{Secret: []byte(canarySecret)}, stderrors.New("kms " + canarySecret)
		}, "s_1", "w_1")
		require.Error(t, err)
		assert.Nil(t, rb)
		assert.NotContains(t, err.Error(), canarySecret)
	})
}
