// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package ssh

import (
	"context"
	"maps"
	"math"

	"github.com/golang/protobuf/ptypes/wrappers"
	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/targets"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/ssh"
	sshStore "github.com/paktek123/hadd/internal/target/ssh/store"
	"github.com/paktek123/hadd/internal/target/store"
)

const (
	defaultPortField       = "attributes.default_port"
	defaultClientPortField = "attributes.default_client_port"
	storageBucketIdField   = "attributes.storage_bucket_id"
	enableRecordingField   = "attributes.enable_session_recording"
	hostKeyPolicyKeysField = "attributes.host_key_policy_keys"
	hostKeyPolicyCasField  = "attributes.host_key_policy_cas"

	// defaultTargetPort is used when a default port is not provided.
	defaultTargetPort = 22
)

type attribute struct {
	*pb.SshTargetAttributes
}

func (a *attribute) Options() []target.Option {
	var opts []target.Option
	if a.GetDefaultPort().GetValue() != 0 {
		opts = append(opts, target.WithDefaultPort(a.GetDefaultPort().GetValue()))
	} else {
		opts = append(opts, target.WithDefaultPort(defaultTargetPort))
	}
	if a.GetDefaultClientPort().GetValue() != 0 {
		opts = append(opts, target.WithDefaultClientPort(a.GetDefaultClientPort().GetValue()))
	}
	if len(a.GetHostKeyPolicyKeys())+len(a.GetHostKeyPolicyCas()) > 0 {
		opts = append(opts, target.WithHostKeyPolicy(a.GetHostKeyPolicyKeys(), a.GetHostKeyPolicyCas()))
	}
	return opts
}

func (a *attribute) Vet() map[string]string {
	badFields := map[string]string{}
	if a.GetDefaultPort() != nil {
		if a.GetDefaultPort().GetValue() == 0 {
			badFields[defaultPortField] = "This field cannot be set to zero."
		}
		if a.GetDefaultPort().GetValue() > math.MaxUint16 {
			badFields[defaultPortField] = "Value is greater than maximum port number."
		}
	}
	vetRecording(a.SshTargetAttributes, badFields)
	// A new target has no credential sources and recording is refused, so the
	// policy is optional here.
	maps.Copy(badFields, policyFieldErrors(a.SshTargetAttributes, false))
	if a.GetDefaultClientPort() != nil {
		if a.GetDefaultClientPort().GetValue() == 0 {
			badFields[defaultClientPortField] = "This field cannot be set to zero."
		}
		if a.GetDefaultClientPort().GetValue() > math.MaxUint16 {
			badFields[defaultClientPortField] = "Value is greater than maximum port number."
		}
	}
	return badFields
}

func (a *attribute) VetForUpdate(p []string) map[string]string {
	badFields := map[string]string{}
	if handlers.MaskContains(p, storageBucketIdField) || handlers.MaskContains(p, enableRecordingField) {
		vetRecording(a.SshTargetAttributes, badFields)
	}
	// Only the masked lists are checked here. The service checks them together
	// with the stored ones and the target's credential sources.
	policy := &pb.SshTargetAttributes{}
	if handlers.MaskContains(p, hostKeyPolicyKeysField) {
		policy.HostKeyPolicyKeys = a.GetHostKeyPolicyKeys()
	}
	if handlers.MaskContains(p, hostKeyPolicyCasField) {
		policy.HostKeyPolicyCas = a.GetHostKeyPolicyCas()
	}
	maps.Copy(badFields, policyFieldErrors(policy, false))
	if handlers.MaskContains(p, defaultPortField) {
		if a.GetDefaultPort() == nil {
			badFields[defaultPortField] = "This field is required."
		} else {
			if a.GetDefaultPort().GetValue() == 0 {
				badFields[defaultPortField] = "This cannot be set to zero."
			}
			if a.GetDefaultPort().GetValue() > math.MaxUint16 {
				badFields[defaultPortField] = "Value is greater than maximum port number."
			}
		}
	}
	if handlers.MaskContains(p, defaultClientPortField) && a.GetDefaultClientPort() != nil {
		if a.GetDefaultClientPort().GetValue() == 0 {
			badFields[defaultClientPortField] = "This cannot be set to zero."
		}
		if a.GetDefaultClientPort().GetValue() > math.MaxUint16 {
			badFields[defaultClientPortField] = "Value is greater than maximum port number."
		}
	}
	return badFields
}

// vetRecording rejects attempts to enable session recording, which is not
// supported by this build. Leaving the fields unset or false/empty is allowed.
func vetRecording(a *pb.SshTargetAttributes, badFields map[string]string) {
	if a.GetEnableSessionRecording().GetValue() {
		badFields[enableRecordingField] = "Session recording is not supported."
	}
	if a.GetStorageBucketId().GetValue() != "" {
		badFields[storageBucketIdField] = "Storage buckets are not supported."
	}
}

func newAttribute(m any) targets.Attributes {
	a := &attribute{
		&pb.SshTargetAttributes{},
	}
	if sshAttr, ok := m.(*pb.Target_SshTargetAttributes); ok {
		a.SshTargetAttributes = sshAttr.SshTargetAttributes
	}
	return a
}

func setAttributes(t target.Target, out *pb.Target) error {
	if t == nil {
		return nil
	}

	attrs := &pb.Target_SshTargetAttributes{
		SshTargetAttributes: &pb.SshTargetAttributes{},
	}
	if t.GetDefaultPort() > 0 {
		attrs.SshTargetAttributes.DefaultPort = &wrappers.UInt32Value{Value: t.GetDefaultPort()}
	}
	if t.GetDefaultClientPort() > 0 {
		attrs.SshTargetAttributes.DefaultClientPort = &wrappers.UInt32Value{Value: t.GetDefaultClientPort()}
	}

	if st, ok := t.(*ssh.Target); ok {
		// An invalid stored policy is an error, never shown as no policy.
		keys, cas, err := st.HostKeyPolicy(context.Background())
		if err != nil {
			return err
		}
		attrs.SshTargetAttributes.HostKeyPolicyKeys = keys
		attrs.SshTargetAttributes.HostKeyPolicyCas = cas
	}

	out.Attrs = attrs
	return nil
}

func noopSessionValidation(context.Context, *session.Session) error { return nil }

func init() {
	var maskManager handlers.MaskManager
	var err error

	if maskManager, err = handlers.NewMaskManager(
		context.Background(),
		handlers.MaskDestination{&sshStore.Target{}, &store.TargetAddress{}},
		handlers.MaskSource{&pb.Target{}, &pb.SshTargetAttributes{}},
	); err != nil {
		panic(err)
	}

	targets.Register(ssh.Subtype, maskManager, newAttribute, setAttributes, noopSessionValidation)
}
