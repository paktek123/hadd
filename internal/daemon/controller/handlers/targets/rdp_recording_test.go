// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/credential"
	"github.com/paktek123/hadd/internal/target"
	"github.com/stretchr/testify/assert"
)

func TestCheckRdpRecordingUpdate(t *testing.T) {
	t.Parallel()
	const bucket = "sb_1234567890"
	injected := []target.CredentialSource{identifiedSource{gateSource{p: credential.InjectedApplicationPurpose}}}
	brokered := []target.CredentialSource{identifiedSource{gateSource{p: credential.BrokeredPurpose}}}
	both := []string{"EnableSessionRecording", "StorageBucketId"}

	rdpTarget := func(record bool, id string, sources []target.CredentialSource) *recordedTarget {
		return &recordedTarget{gateTarget: gateTarget{typ: rdpSubtype, recording: record}, bucket: id, sources: sources}
	}
	off := rdpTarget(false, "", injected)
	on := rdpTarget(true, bucket, injected)

	tests := []struct {
		name            string
		current, update *recordedTarget
		mask            []string
		wantErr         bool
	}{
		{"enable with a bucket", off, rdpTarget(true, bucket, nil), both, false},
		{"unrelated update", on, rdpTarget(false, "", nil), []string{"Name"}, false},
		{"disable", on, rdpTarget(false, "", nil), []string{"EnableSessionRecording"}, false},
		{"replace the bucket", on, rdpTarget(false, "sb_0987654321", nil), []string{"StorageBucketId"}, false},
		{"enable without a bucket", off, rdpTarget(true, "", nil), []string{"EnableSessionRecording"}, true},
		{"bucket without recording", off, rdpTarget(false, bucket, nil), []string{"StorageBucketId"}, true},
		{"clear the bucket while recording", on, rdpTarget(false, "", nil), []string{"StorageBucketId"}, true},
		{"no credential source", rdpTarget(false, "", nil), rdpTarget(true, bucket, nil), both, true},
		{"only a brokered source", rdpTarget(false, "", brokered), rdpTarget(true, bucket, nil), both, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := checkRdpRecordingUpdate(tt.current, tt.update, tt.mask)
			assert.Equal(t, tt.wantErr, err != nil, "%v", err)
		})
	}
}

func TestRdpRecordingNeedsSource(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	on := &gateTarget{typ: rdpSubtype, recording: true}
	injected := []target.CredentialSource{identifiedSource{gateSource{p: credential.InjectedApplicationPurpose}}}
	brokered := []target.CredentialSource{identifiedSource{gateSource{p: credential.BrokeredPurpose}}}

	assert.Error(t, checkRecordingKeepsSource(on, nil))
	assert.NoError(t, checkRecordingKeepsSource(on, []string{"credup_1234567890"}))
	assert.NoError(t, checkRecordingKeepsSource(&gateTarget{typ: rdpSubtype}, nil))

	assert.Error(t, requireRdpRecordingSource(ctx, on, nil))
	assert.Error(t, requireRdpRecordingSource(ctx, on, brokered))
	assert.NoError(t, requireRdpRecordingSource(ctx, on, injected))
	assert.NoError(t, requireRdpRecordingSource(ctx, &gateTarget{typ: rdpSubtype}, nil))
}
