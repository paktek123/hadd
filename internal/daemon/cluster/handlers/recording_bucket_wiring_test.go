// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"testing"

	"github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingTarget overrides only what the lookup reads.
type recordingTarget struct {
	target.Target
	record bool
	bucket string
}

func (r recordingTarget) GetEnableSessionRecording() bool { return r.record }
func (r recordingTarget) GetStorageBucketId() string      { return r.bucket }

type fixedBucketSource struct {
	state *plugin.StorageBucketCredentialState
	err   error
}

func (f fixedBucketSource) LookupRecordingBucket(_ context.Context, id string) (*RecordingBucketData, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &RecordingBucketData{BucketId: id, State: f.state, Secret: []byte("fake-secret")}, nil
}

func TestRecordingBucketDepsLookup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ok := &plugin.StorageBucketCredentialState{State: &plugin.Permissions{Write: &plugin.Permission{State: plugin.StateType_STATE_TYPE_OK}}}
	deps := func(record bool, state *plugin.StorageBucketCredentialState, srcErr error) recordingBucketDeps {
		return recordingBucketDeps{
			session: func(context.Context, string) (*session.Session, error) {
				return &session.Session{
					TargetId: "tssh_1", ProtocolWorkerId: "w_1",
					States: []*session.State{{Status: session.StatusPending}},
				}, nil
			},
			target: func(context.Context, string) (target.Target, error) {
				return recordingTarget{record: record, bucket: "sb_1"}, nil
			},
			states: func(context.Context, string) (map[string]*plugin.StorageBucketCredentialState, error) {
				return map[string]*plugin.StorageBucketCredentialState{"sb_1": state}, nil
			},
			source: func(context.Context, string) (recordingBucketSource, error) {
				return fixedBucketSource{state: state, err: srcErr}, nil
			},
		}
	}

	got, err := deps(true, ok, nil).lookup(ctx, "s_1", "w_1")
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "sb_1", got.GetStorageBucketId())

	for name, tc := range map[string]struct {
		d      recordingBucketDeps
		worker string
	}{
		"other worker":     {deps(true, ok, nil), "w_2"},
		"no recording":     {deps(false, ok, nil), "w_1"},
		"unhealthy bucket": {deps(true, nil, nil), "w_1"},
		"nothing wired":    {recordingBucketDeps{}, "w_1"},
	} {
		got, err := tc.d.lookup(ctx, "s_1", tc.worker)
		require.NoError(t, err, name)
		assert.Nil(t, got, name)
	}

	got, err = deps(true, ok, errors.New("canary-secret")).lookup(ctx, "s_1", "w_1")
	require.Error(t, err)
	assert.Nil(t, got)
	assert.NotContains(t, err.Error(), "canary-secret")
}
