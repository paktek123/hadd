// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"
	"slices"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/target"
)

const rdpSubtype = globals.Subtype("rdp")

// checkRdpRecordingUpdate checks the recording settings an update would leave
// on an rdp target. The worker can only record a session it signed in to itself,
// so recording can not be enabled without one injected credential, and a
// storage bucket can not be set on a target that does not record.
func checkRdpRecordingUpdate(current target.Target, update target.Target, mask []string) error {
	setEnable, setBucket := slices.ContainsFunc(mask, foldEqual(sshEnableRecordingMask)), slices.ContainsFunc(mask, foldEqual(sshStorageBucketMask))
	if current.GetType() != rdpSubtype || (!setEnable && !setBucket) {
		return nil
	}
	enable, bucket := current.GetEnableSessionRecording(), current.GetStorageBucketId()
	if setEnable {
		enable = update.GetEnableSessionRecording()
	}
	if setBucket {
		bucket = update.GetStorageBucketId()
	}
	refuse := func(field, msg string) error {
		return handlers.InvalidArgumentErrorf("Errors in provided fields.", map[string]string{field: msg})
	}
	switch {
	case !enable && setBucket && bucket != "":
		return refuse("attributes.storage_bucket_id", "A storage bucket can only be set on a target that records sessions.")
	case !enable:
		return nil
	case bucket == "":
		return refuse("attributes.storage_bucket_id", "A storage bucket is required while sessions are recorded.")
	case len(injectedSourceIds(current.GetCredentialSources())) != 1:
		return refuse("attributes.enable_session_recording", "Session recording needs one injected application credential source.")
	}
	return nil
}

// requireRdpRecordingSource refuses a session of an rdp target that records and
// does not have exactly one injected credential source, which happens when the
// credential itself was deleted. The session would not be recorded.
func requireRdpRecordingSource(ctx context.Context, t target.Target, sources []target.CredentialSource) error {
	const op = "targets.requireRdpRecordingSource"
	if t.GetType() != rdpSubtype || !t.GetEnableSessionRecording() || len(injectedSourceIds(sources)) == 1 {
		return nil
	}
	return errors.New(ctx, errors.InvalidParameter, op, "rdp target records sessions and does not have one injected credential source")
}
