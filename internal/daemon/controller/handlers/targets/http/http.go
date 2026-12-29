// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package http serves the API of http targets. Importing it lets the API
// create them.
package http

import (
	"context"
	"math"

	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers"
	"github.com/paktek123/hadd/internal/daemon/controller/handlers/targets"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target"
	targethttp "github.com/paktek123/hadd/internal/target/http"
	httpStore "github.com/paktek123/hadd/internal/target/http/store"
	"github.com/paktek123/hadd/internal/target/store"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	defaultPortField       = "attributes.default_port"
	defaultClientPortField = "attributes.default_client_port"
	upstreamSchemeField    = "attributes.scheme"
	caCertificateField     = "attributes.ca_certificate"
	tlsServerNameField     = "attributes.tls_server_name"

	// The messages never repeat the value: a pasted private key must not come
	// back in an error.
	invalidUpstreamScheme = `This must be "https" or "http".`
	invalidCACertificate  = "This must be one or more PEM encoded CA certificates and no private key."
	invalidTLSServerName  = "This must be a DNS name."
	noTLSOverHttp         = "This has no effect over http."

	defaultHttpsPort = 443
	defaultHttpPort  = 80
)

type attribute struct {
	*pb.HttpTargetAttributes
}

func (a *attribute) Options() []target.Option {
	var opts []target.Option
	port := a.GetDefaultPort().GetValue()
	if port == 0 {
		port = defaultHttpsPort
		if a.GetScheme().GetValue() == targethttp.SchemeHttp {
			port = defaultHttpPort
		}
	}
	opts = append(opts, target.WithDefaultPort(port))
	if a.GetDefaultClientPort().GetValue() != 0 {
		opts = append(opts, target.WithDefaultClientPort(a.GetDefaultClientPort().GetValue()))
	}
	if v := a.GetScheme().GetValue(); v != "" {
		opts = append(opts, target.WithUpstreamScheme(v))
	}
	if v := a.GetCaCertificate().GetValue(); v != "" {
		opts = append(opts, target.WithCaCertificate(v))
	}
	if v := a.GetTlsServerName().GetValue(); v != "" {
		opts = append(opts, target.WithTlsServerName(v))
	}
	return opts
}

func (a *attribute) Vet() map[string]string {
	badFields := map[string]string{}
	vetPort(badFields, defaultPortField, a.GetDefaultPort())
	vetPort(badFields, defaultClientPortField, a.GetDefaultClientPort())
	switch scheme := a.GetScheme(); {
	case scheme == nil, scheme.GetValue() == targethttp.SchemeHttps:
	case scheme.GetValue() == targethttp.SchemeHttp:
		if a.GetCaCertificate().GetValue() != "" {
			badFields[caCertificateField] = noTLSOverHttp
		}
		if a.GetTlsServerName().GetValue() != "" {
			badFields[tlsServerNameField] = noTLSOverHttp
		}
	default:
		badFields[upstreamSchemeField] = invalidUpstreamScheme
	}
	a.vetTLSTrust(badFields)
	return badFields
}

// VetForUpdate checks the fields named in the mask; the update ignores the
// others. Trust material on a target whose stored scheme is http is refused by
// the database.
func (a *attribute) VetForUpdate(p []string) map[string]string {
	badFields := map[string]string{}
	if handlers.MaskContains(p, defaultPortField) {
		if a.GetDefaultPort() == nil {
			badFields[defaultPortField] = "This field is required."
		}
		vetPort(badFields, defaultPortField, a.GetDefaultPort())
	}
	if handlers.MaskContains(p, defaultClientPortField) {
		vetPort(badFields, defaultClientPortField, a.GetDefaultClientPort())
	}
	if handlers.MaskContains(p, upstreamSchemeField) {
		switch a.GetScheme().GetValue() {
		case targethttp.SchemeHttps, targethttp.SchemeHttp:
		default:
			badFields[upstreamSchemeField] = invalidUpstreamScheme
		}
	}
	// A trust field named in the mask with no value clears it.
	if handlers.MaskContains(p, caCertificateField) || handlers.MaskContains(p, tlsServerNameField) {
		a.vetTLSTrust(badFields)
	}
	return badFields
}

func vetPort(badFields map[string]string, field string, port *wrapperspb.UInt32Value) {
	switch {
	case port == nil:
	case port.GetValue() == 0:
		badFields[field] = "This field cannot be set to zero."
	case port.GetValue() > math.MaxUint16:
		badFields[field] = "Value is greater than maximum port number."
	}
}

// vetTLSTrust checks each value on its own with the domain validation.
func (a *attribute) vetTLSTrust(badFields map[string]string) {
	ctx := context.Background()
	scratch := &targethttp.Target{Target: &httpStore.Target{}}
	if err := scratch.SetTLSTrust(ctx, a.GetCaCertificate().GetValue(), ""); err != nil {
		badFields[caCertificateField] = invalidCACertificate
	}
	if err := scratch.SetTLSTrust(ctx, "", a.GetTlsServerName().GetValue()); err != nil {
		badFields[tlsServerNameField] = invalidTLSServerName
	}
}

func newAttribute(m any) targets.Attributes {
	a := &attribute{&pb.HttpTargetAttributes{}}
	if httpAttr, ok := m.(*pb.Target_HttpTargetAttributes); ok {
		a.HttpTargetAttributes = httpAttr.HttpTargetAttributes
	}
	return a
}

func setAttributes(t target.Target, out *pb.Target) error {
	if t == nil {
		return nil
	}
	attrs := &pb.HttpTargetAttributes{}
	if t.GetDefaultPort() > 0 {
		attrs.DefaultPort = wrapperspb.UInt32(t.GetDefaultPort())
	}
	if t.GetDefaultClientPort() > 0 {
		attrs.DefaultClientPort = wrapperspb.UInt32(t.GetDefaultClientPort())
	}
	if tt, ok := t.(*targethttp.Target); ok {
		if v := tt.GetUpstreamScheme(); v != "" {
			attrs.Scheme = wrapperspb.String(v)
		}
		if v := tt.GetCaCertificate(); v != "" {
			attrs.CaCertificate = wrapperspb.String(v)
		}
		if v := tt.GetTlsServerName(); v != "" {
			attrs.TlsServerName = wrapperspb.String(v)
		}
	}
	out.Attrs = &pb.Target_HttpTargetAttributes{HttpTargetAttributes: attrs}
	return nil
}

// noopSessionValidation: the settings of an http session are checked when a
// connection is authorized, against the session's own snapshot.
func noopSessionValidation(context.Context, *session.Session) error { return nil }

func init() {
	maskManager, err := handlers.NewMaskManager(
		context.Background(),
		handlers.MaskDestination{&httpStore.Target{}, &store.TargetAddress{}},
		handlers.MaskSource{&pb.Target{}, &pb.HttpTargetAttributes{}},
	)
	if err != nil {
		panic(err)
	}

	targets.Register(targethttp.Subtype, maskManager, newAttribute, setAttributes, noopSessionValidation)
}
