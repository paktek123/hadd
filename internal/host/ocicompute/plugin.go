// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package ocicompute is a dynamic host catalog plugin that lists the running
// Compute instances of one Oracle Cloud Infrastructure compartment.
//
// A catalog signs its requests with its own API signing key, kept as plugin
// secrets. The identity of the machine that runs the plugin is never used.
//
// It fails closed: unknown attributes are refused, and a listing that cannot
// be completed returns an error rather than a partial list. Errors never carry
// the text of an OCI error.
package ocicompute

import (
	"context"
	"regexp"
	"slices"
	"strings"

	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	attrRegion      = "region"
	attrCompartment = "compartment_id"

	attrFreeformTags = "freeform_tags"
	attrDefinedTags  = "defined_tags"

	secretTenancy     = "tenancy"
	secretUser        = "user"
	secretFingerprint = "fingerprint"
	secretPrivateKey  = "private_key"
	secretPassphrase  = "passphrase"
)

// The region becomes part of the host name of the OCI endpoint, so only the
// shape of a region name is accepted.
var (
	regionRe      = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,3}-[0-9]{1,2}$`)
	compartmentRe = regexp.MustCompile(`^ocid1\.(compartment|tenancy)\.oc[0-9]{1,3}\.\.[0-9a-z]{1,200}$`)
	tenancyRe     = regexp.MustCompile(`^ocid1\.tenancy\.oc[0-9]{1,3}\.\.[0-9a-z]{1,200}$`)
	userRe        = regexp.MustCompile(`^ocid1\.user\.oc[0-9]{1,3}\.\.[0-9a-z]{1,200}$`)
	fingerprintRe = regexp.MustCompile(`^([0-9a-f]{2}:){15}[0-9a-f]{2}$`)
)

// settings are the validated values of a catalog.
type settings struct {
	region, compartmentId string

	tenancy, user, fingerprint, privateKey, passphrase string
}

// Plugin implements the host plugin service.
type Plugin struct {
	plgpb.UnimplementedHostPluginServiceServer

	client func(context.Context, settings) (API, error)
}

// New returns the plugin.
func New() *Plugin { return &Plugin{client: newClient} }

var _ plgpb.HostPluginServiceServer = (*Plugin)(nil)

func invalid(msg string) error { return status.Error(codes.InvalidArgument, msg) }

// stringFields reads a struct that may only hold the named string values.
func stringFields(s *structpb.Struct, what string, names ...string) (map[string]string, error) {
	out := map[string]string{}
	for k, v := range s.GetFields() {
		if !slices.Contains(names, k) {
			return nil, invalid("unknown " + what)
		}
		if v.GetStringValue() == "" {
			return nil, invalid(what + " " + k + " must be a non-empty string")
		}
		out[k] = v.GetStringValue()
	}
	return out, nil
}

// parseSettings reads and checks a catalog's attributes and secrets.
func parseSettings(attrs, secrets *structpb.Struct) (settings, error) {
	a, err := stringFields(attrs, "attribute", attrRegion, attrCompartment)
	if err != nil {
		return settings{}, err
	}
	sec, err := stringFields(secrets, "secret", secretTenancy, secretUser, secretFingerprint, secretPrivateKey, secretPassphrase)
	if err != nil {
		return settings{}, err
	}
	s := settings{
		region: a[attrRegion], compartmentId: a[attrCompartment],
		tenancy: sec[secretTenancy], user: sec[secretUser], fingerprint: sec[secretFingerprint],
		privateKey: sec[secretPrivateKey], passphrase: sec[secretPassphrase],
	}
	switch {
	case !regionRe.MatchString(s.region):
		return settings{}, invalid("a valid region is required")
	case !compartmentRe.MatchString(s.compartmentId):
		return settings{}, invalid("compartment_id must be the OCID of a compartment or tenancy")
	case !tenancyRe.MatchString(s.tenancy):
		return settings{}, invalid("the tenancy secret must be a tenancy OCID")
	case !userRe.MatchString(s.user):
		return settings{}, invalid("the user secret must be a user OCID")
	case !fingerprintRe.MatchString(s.fingerprint):
		return settings{}, invalid("the fingerprint secret must be an API key fingerprint")
	case !validKey(s.privateKey, s.passphrase):
		return settings{}, invalid("the private_key secret must be a PEM private key that the passphrase opens")
	}
	return s, nil
}

// persisted holds the secrets to store.
func persisted(s settings) (*plgpb.HostCatalogPersisted, error) {
	m := map[string]any{
		secretTenancy: s.tenancy, secretUser: s.user,
		secretFingerprint: s.fingerprint, secretPrivateKey: s.privateKey,
	}
	if s.passphrase != "" {
		m[secretPassphrase] = s.passphrase
	}
	st, err := structpb.NewStruct(m)
	if err != nil {
		return nil, status.Error(codes.Internal, "cannot store the secrets")
	}
	return &plgpb.HostCatalogPersisted{Secrets: st}, nil
}

// OnCreateCatalog validates a new catalog and returns the secrets to store.
func (p *Plugin) OnCreateCatalog(_ context.Context, req *plgpb.OnCreateCatalogRequest) (*plgpb.OnCreateCatalogResponse, error) {
	s, err := parseSettings(req.GetCatalog().GetAttributes(), req.GetCatalog().GetSecrets())
	if err != nil {
		return nil, err
	}
	per, err := persisted(s)
	if err != nil {
		return nil, err
	}
	return &plgpb.OnCreateCatalogResponse{Persisted: per}, nil
}

// OnUpdateCatalog validates an updated catalog. Secrets that are not part of
// the update stay as they are.
func (p *Plugin) OnUpdateCatalog(_ context.Context, req *plgpb.OnUpdateCatalogRequest) (*plgpb.OnUpdateCatalogResponse, error) {
	secrets := req.GetNewCatalog().GetSecrets()
	if secrets == nil {
		secrets = req.GetPersisted().GetSecrets()
	}
	s, err := parseSettings(req.GetNewCatalog().GetAttributes(), secrets)
	if err != nil {
		return nil, err
	}
	per, err := persisted(s)
	if err != nil {
		return nil, err
	}
	return &plgpb.OnUpdateCatalogResponse{Persisted: per}, nil
}

// OnDeleteCatalog has nothing to clean up.
func (p *Plugin) OnDeleteCatalog(context.Context, *plgpb.OnDeleteCatalogRequest) (*plgpb.OnDeleteCatalogResponse, error) {
	return &plgpb.OnDeleteCatalogResponse{}, nil
}

// filter holds the tags a host of a set must have. Defined tag keys are
// written as namespace.key.
type filter struct {
	freeform, defined map[string]string
}

func tagList(v *structpb.Value, name string) (map[string]string, error) {
	var values []*structpb.Value
	switch k := v.GetKind().(type) {
	case *structpb.Value_StringValue:
		values = []*structpb.Value{v}
	case *structpb.Value_ListValue:
		values = k.ListValue.GetValues()
	}
	if len(values) == 0 {
		return nil, invalid(name + " must be a string or a non-empty list of strings")
	}
	out := map[string]string{}
	for _, e := range values {
		key, value, ok := strings.Cut(e.GetStringValue(), "=")
		if !ok || key == "" {
			return nil, invalid(name + " must be written as key=value")
		}
		if _, dup := out[key]; dup {
			return nil, invalid("a tag key is repeated")
		}
		out[key] = value
	}
	return out, nil
}

func parseFilter(attrs *structpb.Struct) (filter, error) {
	var f filter
	var err error
	for k, v := range attrs.GetFields() {
		switch k {
		case attrFreeformTags:
			f.freeform, err = tagList(v, k)
		case attrDefinedTags:
			if f.defined, err = tagList(v, k); err == nil {
				for key := range f.defined {
					if ns, name, ok := strings.Cut(key, "."); !ok || ns == "" || name == "" {
						return filter{}, invalid("defined_tags must be written as namespace.key=value")
					}
				}
			}
		default:
			return filter{}, invalid("unknown set attribute")
		}
		if err != nil {
			return filter{}, err
		}
	}
	return f, nil
}

// OnCreateSet validates the filters of a new host set.
func (p *Plugin) OnCreateSet(_ context.Context, req *plgpb.OnCreateSetRequest) (*plgpb.OnCreateSetResponse, error) {
	if _, err := parseFilter(req.GetSet().GetAttributes()); err != nil {
		return nil, err
	}
	return &plgpb.OnCreateSetResponse{}, nil
}

// OnUpdateSet validates the filters of an updated host set.
func (p *Plugin) OnUpdateSet(_ context.Context, req *plgpb.OnUpdateSetRequest) (*plgpb.OnUpdateSetResponse, error) {
	if _, err := parseFilter(req.GetNewSet().GetAttributes()); err != nil {
		return nil, err
	}
	return &plgpb.OnUpdateSetResponse{}, nil
}

// OnDeleteSet has nothing to clean up.
func (p *Plugin) OnDeleteSet(context.Context, *plgpb.OnDeleteSetRequest) (*plgpb.OnDeleteSetResponse, error) {
	return &plgpb.OnDeleteSetResponse{}, nil
}
