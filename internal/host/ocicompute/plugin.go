// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package ocicompute is a dynamic host catalog plugin that lists the running
// Compute instances of one Oracle Cloud Infrastructure compartment.
//
// It is not registered yet: which credentials it may use is an open security
// decision, so the client is injected and a catalog with any secret is
// refused.
//
// It fails closed: unknown attributes are refused, and a listing that cannot
// be completed returns an error rather than a partial list. Errors never carry
// the text of an OCI error.
package ocicompute

import (
	"context"
	"regexp"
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
)

// The region becomes part of the host name of the OCI endpoint, so only the
// shape of a region name is accepted.
var (
	regionRe      = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,3}-[0-9]{1,2}$`)
	compartmentRe = regexp.MustCompile(`^ocid1\.(compartment|tenancy)\.oc[0-9]{1,3}\.\.[0-9a-z]{1,200}$`)
)

// Settings are the validated values of a catalog. ProjectId is the scope id
// hadd sets on the catalog, never a value from its attributes.
type Settings struct {
	ProjectId, Region, CompartmentId string
}

// ClientFunc makes the OCI client for one catalog.
type ClientFunc func(context.Context, Settings) (API, error)

// Plugin implements the host plugin service.
type Plugin struct {
	plgpb.UnimplementedHostPluginServiceServer

	client ClientFunc
}

// New returns the plugin. client must not be nil.
func New(client ClientFunc) *Plugin { return &Plugin{client: client} }

var _ plgpb.HostPluginServiceServer = (*Plugin)(nil)

func invalid(msg string) error { return status.Error(codes.InvalidArgument, msg) }

func parseSettings(projectId string, attrs, secrets *structpb.Struct) (Settings, error) {
	s := Settings{ProjectId: projectId}
	for k, v := range attrs.GetFields() {
		switch k {
		case attrRegion:
			s.Region = v.GetStringValue()
		case attrCompartment:
			s.CompartmentId = v.GetStringValue()
		default:
			return Settings{}, invalid("unknown attribute")
		}
	}
	switch {
	case len(secrets.GetFields()) > 0:
		return Settings{}, invalid("secrets are not yet supported")
	case !regionRe.MatchString(s.Region):
		return Settings{}, invalid("a valid region is required")
	case !compartmentRe.MatchString(s.CompartmentId):
		return Settings{}, invalid("compartment_id must be the OCID of a compartment or tenancy")
	}
	return s, nil
}

// OnCreateCatalog validates a new catalog.
func (p *Plugin) OnCreateCatalog(_ context.Context, req *plgpb.OnCreateCatalogRequest) (*plgpb.OnCreateCatalogResponse, error) {
	c := req.GetCatalog()
	if _, err := parseSettings(c.GetScopeId(), c.GetAttributes(), c.GetSecrets()); err != nil {
		return nil, err
	}
	return &plgpb.OnCreateCatalogResponse{}, nil
}

// OnUpdateCatalog validates an updated catalog.
func (p *Plugin) OnUpdateCatalog(_ context.Context, req *plgpb.OnUpdateCatalogRequest) (*plgpb.OnUpdateCatalogResponse, error) {
	c := req.GetNewCatalog()
	if _, err := parseSettings(c.GetScopeId(), c.GetAttributes(), c.GetSecrets()); err != nil {
		return nil, err
	}
	return &plgpb.OnUpdateCatalogResponse{}, nil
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
