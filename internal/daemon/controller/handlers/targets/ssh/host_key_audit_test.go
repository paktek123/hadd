// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh_test

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/hashicorp/go-hclog"
	"github.com/paktek123/hadd/internal/daemon/controller/auth"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	pbs "github.com/paktek123/hadd/internal/gen/controller/api/services"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/target/ssh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Every change of a host key policy writes one audit event with fingerprints,
// and nothing else of the key.
func TestSshHostKeyPolicyAudit(t *testing.T) {
	conn, _ := db.TestSetup(t, "postgres")
	wrapper := db.TestWrapper(t)
	testKms := kms.TestKms(t, conn, wrapper)
	_, proj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	s, err := testService(t, context.Background(), conn, testKms, wrapper)
	require.NoError(t, err)

	c := event.TestEventerConfig(t, "TestSshHostKeyPolicyAudit", event.TestWithAuditSink(t))
	lock := &sync.Mutex{}
	eventer, err := event.NewEventer(hclog.New(&hclog.LoggerOptions{Mutex: lock, Name: "test"}), lock, "TestSshHostKeyPolicyAudit", c.EventerConfig)
	require.NoError(t, err)
	ctx := auth.DisabledAuthTestContext(func() (*iam.Repository, error) {
		return iam.TestRepo(t, conn, wrapper), nil
	}, proj.GetPublicId())
	ctx, err = event.NewEventerContext(ctx, eventer)
	require.NoError(t, err)
	ctx, err = event.NewRequestInfoContext(ctx, event.TestRequestInfo(t))
	require.NoError(t, err)

	const body = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	const fingerprint = "SHA256:"
	key := "ssh-ed25519 " + body + " canary-comment"
	// events returns what was written since the last call.
	read := 0
	events := func() string {
		b, err := os.ReadFile(c.AllEvents.Name())
		require.NoError(t, err)
		out := string(b[read:])
		read = len(b)
		assert.NotContains(t, out, body)
		assert.NotContains(t, out, "canary-comment")
		return out
	}
	const name = "ssh_target_host_key_policy_change"

	res, err := s.CreateTarget(ctx, &pbs.CreateTargetRequest{Item: &pb.Target{
		ScopeId: proj.GetPublicId(), Name: wrapperspb.String("audited"), Type: ssh.Subtype.String(),
		Attrs: &pb.Target_SshTargetAttributes{SshTargetAttributes: &pb.SshTargetAttributes{HostKeyPolicyKeys: []string{key}}},
	}})
	require.NoError(t, err)
	id := res.GetItem().GetId()
	got := events()
	assert.Equal(t, 1, strings.Count(got, name))
	assert.Contains(t, got, id)
	assert.Contains(t, got, fingerprint)

	version := res.GetItem().GetVersion()
	update := func(path string, item *pb.Target) {
		t.Helper()
		item.Version = version
		res, err := s.UpdateTarget(ctx, &pbs.UpdateTargetRequest{Id: id, Item: item, UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{path}}})
		require.NoError(t, err)
		version = res.GetItem().GetVersion()
	}
	keys := func(k ...string) *pb.Target {
		return &pb.Target{Attrs: &pb.Target_SshTargetAttributes{SshTargetAttributes: &pb.SshTargetAttributes{HostKeyPolicyKeys: k}}}
	}

	update("name", &pb.Target{Name: wrapperspb.String("renamed")})
	assert.NotContains(t, events(), name)
	update("attributes.host_key_policy_keys", keys(key))
	assert.NotContains(t, events(), name, "the same key")
	update("attributes.host_key_policy_keys", keys())
	got = events()
	assert.Equal(t, 1, strings.Count(got, name))
	assert.Contains(t, got, fingerprint)
}
