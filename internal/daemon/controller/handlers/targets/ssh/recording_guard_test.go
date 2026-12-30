// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// TestRecordingAttributes checks what the attributes alone decide. A new
// target has no credential to record with, so neither recording field is
// accepted on create. An update is checked against the stored target by the
// service.
func TestRecordingAttributes(t *testing.T) {
	enable := &pb.SshTargetAttributes{EnableSessionRecording: wrapperspb.Bool(true)}
	bucket := &pb.SshTargetAttributes{StorageBucketId: wrapperspb.String("sb_1234567890")}
	off := &pb.SshTargetAttributes{EnableSessionRecording: wrapperspb.Bool(false), StorageBucketId: wrapperspb.String("")}
	fields := []string{enableRecordingField, storageBucketIdField}

	t.Run("create", func(t *testing.T) {
		assert.Contains(t, (&attribute{enable}).Vet(), enableRecordingField)
		assert.Contains(t, (&attribute{bucket}).Vet(), storageBucketIdField)
		assert.Empty(t, (&attribute{off}).Vet())
		assert.Empty(t, (&attribute{&pb.SshTargetAttributes{}}).Vet())
	})
	t.Run("update", func(t *testing.T) {
		assert.Empty(t, (&attribute{enable}).VetForUpdate(fields))
		assert.Empty(t, (&attribute{bucket}).VetForUpdate(fields))
		assert.Empty(t, (&attribute{off}).VetForUpdate(fields))
		bad := &pb.SshTargetAttributes{StorageBucketId: wrapperspb.String("nonsense")}
		assert.Contains(t, (&attribute{bad}).VetForUpdate(fields), storageBucketIdField)
	})
}
