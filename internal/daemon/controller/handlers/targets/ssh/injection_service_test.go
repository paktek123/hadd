// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh_test

import (
	"context"
	"testing"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	credstatic "github.com/paktek123/hadd/internal/credential/static"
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

// The host key policy and the injected credential source of an ssh target,
// through the API.
func TestSshInjectionApi(t *testing.T) {
	// Policy changes are audited, so an eventer is needed.
	event.TestWithoutEventing(t)
	conn, _ := db.TestSetup(t, "postgres")
	wrapper := db.TestWrapper(t)
	kms := kms.TestKms(t, conn, wrapper)
	_, proj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	ctx := auth.DisabledAuthTestContext(func() (*iam.Repository, error) {
		return iam.TestRepo(t, conn, wrapper), nil
	}, proj.GetPublicId())
	s, err := testService(t, context.Background(), conn, kms, wrapper)
	require.NoError(t, err)

	store := credstatic.TestCredentialStore(t, conn, wrapper, proj.GetPublicId())
	creds := credstatic.TestUsernamePasswordCredentials(t, conn, wrapper, "user", "pass", store.GetPublicId(), proj.GetPublicId(), 2)
	domain := credstatic.TestUsernamePasswordDomainCredentials(t, conn, wrapper, "user", "pass", "domain", store.GetPublicId(), proj.GetPublicId(), 1)

	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	attrs := func(keys ...string) *pb.Target_SshTargetAttributes {
		return &pb.Target_SshTargetAttributes{SshTargetAttributes: &pb.SshTargetAttributes{HostKeyPolicyKeys: keys}}
	}
	create := func(name string, a *pb.Target_SshTargetAttributes) *pb.Target {
		item := &pb.Target{ScopeId: proj.GetPublicId(), Name: wrapperspb.String(name), Type: ssh.Subtype.String()}
		if a != nil {
			item.Attrs = a
		}
		res, err := s.CreateTarget(ctx, &pbs.CreateTargetRequest{Item: item})
		require.NoError(t, err)
		return res.GetItem()
	}
	get := func(id string) *pb.Target {
		res, err := s.GetTarget(ctx, &pbs.GetTargetRequest{Id: id})
		require.NoError(t, err)
		return res.GetItem()
	}
	add := func(tar *pb.Target, ids ...string) error {
		_, err := s.AddTargetCredentialSources(ctx, &pbs.AddTargetCredentialSourcesRequest{
			Id: tar.GetId(), Version: get(tar.GetId()).GetVersion(), InjectedApplicationCredentialSourceIds: ids,
		})
		return err
	}
	set := func(tar *pb.Target, ids ...string) error {
		_, err := s.SetTargetCredentialSources(ctx, &pbs.SetTargetCredentialSourcesRequest{
			Id: tar.GetId(), Version: get(tar.GetId()).GetVersion(), InjectedApplicationCredentialSourceIds: ids,
		})
		return err
	}
	setKeys := func(tar *pb.Target, keys ...string) error {
		_, err := s.UpdateTarget(ctx, &pbs.UpdateTargetRequest{
			Id:         tar.GetId(),
			Item:       &pb.Target{Version: get(tar.GetId()).GetVersion(), Attrs: attrs(keys...)},
			UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"attributes.host_key_policy_keys"}},
		})
		return err
	}

	bare := create("no policy", nil)
	assert.Error(t, add(bare, creds[0].GetPublicId()), "no policy")
	assert.Error(t, set(bare, creds[0].GetPublicId()), "no policy")
	assert.Empty(t, get(bare.GetId()).GetInjectedApplicationCredentialSourceIds())

	tar := create("with policy", attrs(key+"\n"))
	assert.Equal(t, []string{key}, get(tar.GetId()).GetSshTargetAttributes().GetHostKeyPolicyKeys())
	// Nothing to inject yet, so the policy can be cleared and set again.
	require.NoError(t, setKeys(tar))
	assert.Empty(t, get(tar.GetId()).GetSshTargetAttributes().GetHostKeyPolicyKeys())
	require.NoError(t, setKeys(tar, key))

	assert.Error(t, add(tar, domain[0].GetPublicId()), "a kind that cannot be injected")
	assert.Error(t, add(tar, creds[0].GetPublicId(), creds[1].GetPublicId()), "two at once")
	require.NoError(t, add(tar, creds[0].GetPublicId()))
	assert.Error(t, add(tar, creds[1].GetPublicId()), "a second one")
	assert.Error(t, set(tar, creds[0].GetPublicId(), creds[1].GetPublicId()), "two")
	require.NoError(t, set(tar, creds[1].GetPublicId()))
	assert.Error(t, setKeys(tar), "clearing the policy of an injecting target")
	assert.Error(t, setKeys(tar, "not a key"))
	// An update of another field keeps the policy, in the response too.
	res, err := s.UpdateTarget(ctx, &pbs.UpdateTargetRequest{
		Id:         tar.GetId(),
		Item:       &pb.Target{Version: get(tar.GetId()).GetVersion(), Name: wrapperspb.String("renamed")},
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"name"}},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{key}, res.GetItem().GetSshTargetAttributes().GetHostKeyPolicyKeys())
	got := get(tar.GetId())
	assert.Equal(t, []string{key}, got.GetSshTargetAttributes().GetHostKeyPolicyKeys())
	assert.Equal(t, []string{creds[1].GetPublicId()}, got.GetInjectedApplicationCredentialSourceIds())
}
