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
	"google.golang.org/protobuf/types/known/structpb"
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
	return &RecordingBucketData{BucketId: id, State: f.state, Secret: []byte("fake-secret"), PluginName: "aws", Attributes: &structpb.Struct{}}, nil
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

func TestRecordingBucketDepsLookupRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	writeErr := &plugin.StorageBucketCredentialState{State: &plugin.Permissions{Write: &plugin.Permission{State: plugin.StateType_STATE_TYPE_ERROR}}}
	ok := &plugin.StorageBucketCredentialState{State: &plugin.Permissions{Write: &plugin.Permission{State: plugin.StateType_STATE_TYPE_OK}}}
	sess := func(status session.Status, worker string, err error) func(context.Context, string) (*session.Session, error) {
		return func(context.Context, string) (*session.Session, error) {
			s := &session.Session{TargetId: "tssh_1", ProtocolWorkerId: worker}
			if status != "" {
				s.States = []*session.State{{Status: status}}
			}
			return s, err
		}
	}
	tgt := func(bucket string, err error) func(context.Context, string) (target.Target, error) {
		return func(context.Context, string) (target.Target, error) {
			return recordingTarget{record: true, bucket: bucket}, err
		}
	}
	states := func(st *plugin.StorageBucketCredentialState, err error) workerBucketStateLister {
		return func(context.Context, string) (map[string]*plugin.StorageBucketCredentialState, error) {
			return map[string]*plugin.StorageBucketCredentialState{"sb_1": st}, err
		}
	}
	boom := errors.New("canary-secret")

	cases := map[string]func(d *recordingBucketDeps){
		"canceling":        func(d *recordingBucketDeps) { d.session = sess(session.StatusCanceling, "w_1", nil) },
		"terminated":       func(d *recordingBucketDeps) { d.session = sess(session.StatusTerminated, "w_1", nil) },
		"no states":        func(d *recordingBucketDeps) { d.session = sess("", "w_1", nil) },
		"no worker":        func(d *recordingBucketDeps) { d.session = sess(session.StatusActive, "", nil) },
		"session error":    func(d *recordingBucketDeps) { d.session = sess(session.StatusActive, "w_1", boom) },
		"target error":     func(d *recordingBucketDeps) { d.target = tgt("sb_1", boom) },
		"no bucket":        func(d *recordingBucketDeps) { d.target = tgt("", nil) },
		"states error":     func(d *recordingBucketDeps) { d.states = states(ok, boom) },
		"write not usable": func(d *recordingBucketDeps) { d.states = states(writeErr, nil) },
	}
	for name, change := range cases {
		d := recordingBucketDeps{
			session: sess(session.StatusActive, "w_1", nil),
			target:  tgt("sb_1", nil),
			states:  states(ok, nil),
			source: func(context.Context, string) (recordingBucketSource, error) {
				return fixedBucketSource{state: ok}, nil
			},
		}
		change(&d)
		got, err := d.lookup(ctx, "s_1", "w_1")
		require.NoError(t, err, name)
		assert.Nil(t, got, name)
	}
}

func TestSetRecordingBucketReposMissingFactory(t *testing.T) {
	t.Parallel()
	ws := &workerServiceServer{}
	ws.SetRecordingBucketRepos(nil, nil, nil)
	assert.Nil(t, ws.recordingBucketFn)
}
