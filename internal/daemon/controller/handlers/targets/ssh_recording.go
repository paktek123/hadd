// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"
	"slices"

	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/target"
)

const (
	sshEnableRecordingMask = "enablesessionrecording"
	sshStorageBucketMask   = "storagebucketid"
	sshModeratorMask       = "requiremoderator"
)

// sshModeratedTarget is an ssh target, which may require a moderator.
type sshModeratedTarget interface {
	GetRequireModerator() bool
}

func requiresModerator(t target.Target) bool {
	m, ok := t.(sshModeratedTarget)
	return ok && m.GetRequireModerator()
}

// checkSshRecordingUpdate checks the recording settings an update would leave
// on an ssh target. Only a session with one injected credential and a host key
// policy can be recorded, so recording can not be enabled without them, and a
// storage bucket can not be set on a target that does not record. A moderator
// watches the recorded output, so only a target that records can require one.
// It runs after checkSshPolicyUpdate, which leaves the resulting policy on
// current.
func checkSshRecordingUpdate(ctx context.Context, current target.Target, update target.Target, mask []string) error {
	setEnable, setBucket := slices.ContainsFunc(mask, foldEqual(sshEnableRecordingMask)), slices.ContainsFunc(mask, foldEqual(sshStorageBucketMask))
	setModerator := slices.ContainsFunc(mask, foldEqual(sshModeratorMask))
	if current.GetType() != sshSubtype || (!setEnable && !setBucket && !setModerator) {
		return nil
	}
	enable, bucket := current.GetEnableSessionRecording(), current.GetStorageBucketId()
	if setEnable {
		enable = update.GetEnableSessionRecording()
	}
	if setBucket {
		bucket = update.GetStorageBucketId()
	}
	moderated := requiresModerator(current)
	if setModerator {
		moderated = requiresModerator(update)
	}
	refuse := func(field, msg string) error {
		return handlers.InvalidArgumentErrorf("Errors in provided fields.", map[string]string{field: msg})
	}
	switch {
	case moderated && !enable:
		return refuse("attributes.require_moderator", "Only a target that records sessions can require a moderator.")
	// Only the recording fields are checked again when they change: removing
	// the requirement needs nothing else.
	case !setEnable && !setBucket && !moderated:
		return nil
	case !enable && setBucket && bucket != "":
		return refuse("attributes.storage_bucket_id", "A storage bucket can only be set on a target that records sessions.")
	case !enable:
		return nil
	case bucket == "":
		return refuse("attributes.storage_bucket_id", "A storage bucket is required while sessions are recorded.")
	case len(injectedSourceIds(current.GetCredentialSources())) != 1:
		return refuse("attributes.enable_session_recording", "Session recording needs one injected application credential source.")
	}
	r, ok := current.(hostKeyPolicyReader)
	if !ok {
		return refuse("attributes.enable_session_recording", "Session recording needs a host key policy.")
	}
	if keys, cas, err := r.HostKeyPolicy(ctx); err != nil || len(keys)+len(cas) == 0 {
		return refuse("attributes.enable_session_recording", "Session recording needs a host key policy.")
	}
	return nil
}
