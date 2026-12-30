// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: BUSL-1.1

package rdp

import (
	"context"
	"math"

	"github.com/golang/protobuf/ptypes/wrappers"
	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/targets"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/rdp"
	rdpStore "github.com/paktek123/hadd/internal/target/rdp/store"
	"github.com/paktek123/hadd/internal/target/store"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	defaultPortField       = "attributes.default_port"
	defaultClientPortField = "attributes.default_client_port"
	storageBucketIdField   = "attributes.storage_bucket_id"
	enableRecordingField   = "attributes.enable_session_recording"
	caCertificateField     = "attributes.ca_certificate"
	tlsServerNameField     = "attributes.tls_server_name"

	// The messages never repeat the value: a pasted private key must not come
	// back in an error.
	invalidCACertificate = "This must be one or more PEM encoded CA certificates and no private key."
	invalidTLSServerName = "This must be a DNS name."

	// defaultTargetPort is used when a default port is not provided.
	defaultTargetPort = 3389
)

type attribute struct {
	*pb.RdpTargetAttributes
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
	if v := a.GetCaCertificate().GetValue(); v != "" {
		opts = append(opts, target.WithCaCertificate(v))
	}
	if v := a.GetTlsServerName().GetValue(); v != "" {
		opts = append(opts, target.WithTlsServerName(v))
	}
	if a.GetEnableSessionRecording().GetValue() {
		opts = append(opts, target.WithEnableSessionRecording(true))
	}
	if id := a.GetStorageBucketId().GetValue(); id != "" {
		opts = append(opts, target.WithStorageBucketId(id))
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
	vetRecording(a.RdpTargetAttributes, badFields)
	vetTLSTrust(a.RdpTargetAttributes, badFields)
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
	// The service checks the recording fields together with the stored target.
	if handlers.MaskContains(p, storageBucketIdField) {
		if id := a.GetStorageBucketId().GetValue(); id != "" && !handlers.ValidId(handlers.Id(id), globals.PluginStorageBucketPrefix) {
			badFields[storageBucketIdField] = "Incorrectly formatted identifier."
		}
	}
	// A trust field named in the mask with no value clears it.
	if handlers.MaskContains(p, caCertificateField) || handlers.MaskContains(p, tlsServerNameField) {
		vetTLSTrust(a.RdpTargetAttributes, badFields)
	}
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

// vetRecording rejects the recording settings on a new target: recording needs
// an injected credential, which a new target does not have yet. Leaving the
// fields unset or false/empty is allowed.
func vetRecording(a *pb.RdpTargetAttributes, badFields map[string]string) {
	if a.GetEnableSessionRecording().GetValue() {
		badFields[enableRecordingField] = "Add an injected application credential source to the target, then enable session recording with an update."
	}
	if a.GetStorageBucketId().GetValue() != "" {
		badFields[storageBucketIdField] = "Set the storage bucket with the update that enables session recording."
	}
}

// vetTLSTrust checks each value on its own with the domain validation.
func vetTLSTrust(a *pb.RdpTargetAttributes, badFields map[string]string) {
	ctx := context.Background()
	scratch := &rdp.Target{Target: &rdpStore.Target{}}
	if err := scratch.SetTLSTrust(ctx, a.GetCaCertificate().GetValue(), ""); err != nil {
		badFields[caCertificateField] = invalidCACertificate
	}
	if err := scratch.SetTLSTrust(ctx, "", a.GetTlsServerName().GetValue()); err != nil {
		badFields[tlsServerNameField] = invalidTLSServerName
	}
}

func newAttribute(m any) targets.Attributes {
	a := &attribute{
		&pb.RdpTargetAttributes{},
	}
	if rdpAttr, ok := m.(*pb.Target_RdpTargetAttributes); ok {
		a.RdpTargetAttributes = rdpAttr.RdpTargetAttributes
	}
	return a
}

func setAttributes(t target.Target, out *pb.Target) error {
	if t == nil {
		return nil
	}

	attrs := &pb.Target_RdpTargetAttributes{
		RdpTargetAttributes: &pb.RdpTargetAttributes{},
	}
	if t.GetDefaultPort() > 0 {
		attrs.RdpTargetAttributes.DefaultPort = &wrappers.UInt32Value{Value: t.GetDefaultPort()}
	}
	if t.GetDefaultClientPort() > 0 {
		attrs.RdpTargetAttributes.DefaultClientPort = &wrappers.UInt32Value{Value: t.GetDefaultClientPort()}
	}

	if tt, ok := t.(*rdp.Target); ok {
		if v := tt.GetCaCertificate(); v != "" {
			attrs.RdpTargetAttributes.CaCertificate = wrapperspb.String(v)
		}
		if v := tt.GetTlsServerName(); v != "" {
			attrs.RdpTargetAttributes.TlsServerName = wrapperspb.String(v)
		}
	}
	if t.GetEnableSessionRecording() {
		attrs.RdpTargetAttributes.EnableSessionRecording = wrapperspb.Bool(true)
	}
	if id := t.GetStorageBucketId(); id != "" {
		attrs.RdpTargetAttributes.StorageBucketId = wrapperspb.String(id)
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
		handlers.MaskDestination{&rdpStore.Target{}, &store.TargetAddress{}},
		handlers.MaskSource{&pb.Target{}, &pb.RdpTargetAttributes{}},
	); err != nil {
		panic(err)
	}

	targets.Register(rdp.Subtype, maskManager, newAttribute, setAttributes, noopSessionValidation)
}
