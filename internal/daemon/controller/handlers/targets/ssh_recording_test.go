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

type recordedTarget struct {
	gateTarget
	bucket  string
	sources []target.CredentialSource
	// moderated is whether the target requires a moderator.
	moderated bool
}

func (r *recordedTarget) GetRequireModerator() bool { return r.moderated }

func (r *recordedTarget) GetStorageBucketId() string                      { return r.bucket }
func (r *recordedTarget) GetCredentialSources() []target.CredentialSource { return r.sources }

type identifiedSource struct{ gateSource }

func (identifiedSource) Id() string { return "credup_1234567890" }

func TestCheckSshRecordingUpdate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const bucket = "sb_1234567890"
	injected := []target.CredentialSource{identifiedSource{gateSource{p: credential.InjectedApplicationPurpose}}}
	brokered := []target.CredentialSource{identifiedSource{gateSource{p: credential.BrokeredPurpose}}}
	both := []string{"EnableSessionRecording", "StorageBucketId"}

	ready := func(mod func(*recordedTarget)) *recordedTarget {
		r := &recordedTarget{gateTarget: gateTarget{typ: sshSubtype, keys: []string{"key"}}, sources: injected}
		if mod != nil {
			mod(r)
		}
		return r
	}
	recording := func(r *recordedTarget) { r.recording, r.bucket = true, bucket }
	update := func(enable bool, id string) *recordedTarget {
		return &recordedTarget{gateTarget: gateTarget{typ: sshSubtype, recording: enable}, bucket: id}
	}

	moderatedRecording := func(r *recordedTarget) { recording(r); r.moderated = true }
	require := func(required bool) *recordedTarget {
		u := update(false, "")
		u.moderated = required
		return u
	}
	enableModerated := update(true, bucket)
	enableModerated.moderated = true
	moderator := []string{"RequireModerator"}

	tests := []struct {
		name    string
		current *recordedTarget
		update  *recordedTarget
		mask    []string
		wantErr bool
	}{
		{"enable with a bucket", ready(nil), update(true, bucket), both, false},
		{"unrelated update", ready(recording), update(false, ""), []string{"Name"}, false},
		{"disable", ready(recording), update(false, ""), []string{"EnableSessionRecording"}, false},
		{"clear the bucket when not recording", ready(nil), update(false, ""), []string{"StorageBucketId"}, false},
		{"replace the bucket", ready(recording), update(false, "sb_0987654321"), []string{"StorageBucketId"}, false},
		{"enable without a bucket", ready(nil), update(true, ""), []string{"EnableSessionRecording"}, true},
		{"bucket without recording", ready(nil), update(false, bucket), []string{"StorageBucketId"}, true},
		{"clear the bucket while recording", ready(recording), update(false, ""), []string{"StorageBucketId"}, true},
		{"no credential source", ready(func(r *recordedTarget) { r.sources = nil }), update(true, bucket), both, true},
		{"only a brokered source", ready(func(r *recordedTarget) { r.sources = brokered }), update(true, bucket), both, true},
		{"no host key policy", ready(func(r *recordedTarget) { r.keys = nil }), update(true, bucket), both, true},
		{"require a moderator", ready(recording), require(true), moderator, false},
		{"require a moderator without recording", ready(nil), require(true), moderator, true},
		{"enable recording and require a moderator", ready(nil), enableModerated, append([]string{"RequireModerator"}, both...), false},
		{"stop recording while a moderator is required", ready(moderatedRecording), update(false, ""), []string{"EnableSessionRecording"}, true},
		{"clear the bucket while a moderator is required", ready(moderatedRecording), update(false, ""), []string{"StorageBucketId"}, true},
		{"remove the requirement", ready(moderatedRecording), require(false), moderator, false},
		{"remove the requirement and stop recording", ready(moderatedRecording), require(false), []string{"RequireModerator", "EnableSessionRecording"}, false},
		{"unrelated update of a moderated target", ready(moderatedRecording), require(false), []string{"Name"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := checkSshRecordingUpdate(ctx, tt.current, tt.update, tt.mask)
			assert.Equal(t, tt.wantErr, err != nil, "%v", err)
		})
	}
}

func TestCheckSshRecordingKeepsSource(t *testing.T) {
	t.Parallel()
	on := &gateTarget{typ: sshSubtype, recording: true}
	assert.Error(t, checkSshRecordingKeepsSource(on, nil))
	assert.NoError(t, checkSshRecordingKeepsSource(on, []string{"credup_1234567890"}))
	assert.NoError(t, checkSshRecordingKeepsSource(&gateTarget{typ: sshSubtype}, nil))
	assert.NoError(t, checkSshRecordingKeepsSource(&gateTarget{typ: "tcp", recording: true}, nil))
}
