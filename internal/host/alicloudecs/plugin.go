// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package alicloudecs is a dynamic host catalog plugin that lists the running
// Alibaba Cloud ECS instances of one region.
//
// A catalog signs its requests with its own access key, kept as plugin
// secrets. With role_arn the key is used to assume that role, with an external
// id made from the id of the catalog's project, which the caller cannot
// choose. The identity of the machine that runs the plugin is never used.
//
// It fails closed: unknown attributes are refused, and a listing that cannot
// be completed returns an error rather than a partial list. Errors never carry
// the text of an Alibaba Cloud error.
package alicloudecs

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
	attrRegion = "region"
	attrTags   = "tags"

	attrRoleArn = "role_arn"

	secretKeyId  = "access_key_id"
	secretAccess = "access_key_secret"

	// externalIdPrefix and the project id make up the external id.
	externalIdPrefix = "hadd:"
)

// The region becomes part of the host name of the ECS endpoint, so only the
// shape of a region name is accepted.
var regionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,3}(-[0-9]{1,2})?$`)

var (
	roleRe    = regexp.MustCompile(`^acs:ram::[0-9]{1,32}:role/[\w.-]{1,64}$`)
	projectRe = regexp.MustCompile(`^p_[0-9A-Za-z]{1,58}$`)
	keyRe     = regexp.MustCompile(`^[0-9A-Za-z._-]{1,128}$`)
)

// settings are the validated values of a catalog.
type settings struct {
	region, roleArn, projectId, externalId string
	keyId, secret                          string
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

// parseSettings reads a catalog's values. projectId is the scope id hadd sets
// on the catalog, never a value from its attributes.
func parseSettings(projectId string, attrs, secrets *structpb.Struct) (settings, error) {
	a, err := stringFields(attrs, "attribute", attrRegion, attrRoleArn)
	if err != nil {
		return settings{}, err
	}
	sec, err := stringFields(secrets, "secret", secretKeyId, secretAccess)
	if err != nil {
		return settings{}, err
	}
	s := settings{
		region: a[attrRegion], roleArn: a[attrRoleArn],
		keyId: sec[secretKeyId], secret: sec[secretAccess],
	}
	switch {
	case !regionRe.MatchString(s.region):
		return settings{}, invalid("a valid region is required")
	case !keyRe.MatchString(s.keyId) || s.secret == "":
		return settings{}, invalid("the access_key_id and access_key_secret secrets are required")
	case s.roleArn != "" && !roleRe.MatchString(s.roleArn):
		return settings{}, invalid("role_arn is not a RAM role ARN")
	case s.roleArn != "" && !projectRe.MatchString(projectId):
		return settings{}, invalid("a role can only be assumed for a catalog in a project")
	}
	if s.roleArn != "" {
		s.projectId, s.externalId = projectId, externalIdPrefix+projectId
	}
	return s, nil
}

// persisted holds the secrets to store.
func persisted(s settings) (*plgpb.HostCatalogPersisted, error) {
	st, err := structpb.NewStruct(map[string]any{secretKeyId: s.keyId, secretAccess: s.secret})
	if err != nil {
		return nil, status.Error(codes.Internal, "cannot store the secrets")
	}
	return &plgpb.HostCatalogPersisted{Secrets: st}, nil
}

// OnCreateCatalog validates a new catalog and returns the secrets to store.
func (p *Plugin) OnCreateCatalog(_ context.Context, req *plgpb.OnCreateCatalogRequest) (*plgpb.OnCreateCatalogResponse, error) {
	c := req.GetCatalog()
	s, err := parseSettings(c.GetScopeId(), c.GetAttributes(), c.GetSecrets())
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
	c := req.GetNewCatalog()
	secrets := c.GetSecrets()
	if secrets == nil {
		secrets = req.GetPersisted().GetSecrets()
	}
	s, err := parseSettings(c.GetScopeId(), c.GetAttributes(), secrets)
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

// filter holds the tags a host of a set must have.
type filter struct {
	tags map[string]string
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
		if k != attrTags {
			return filter{}, invalid("unknown set attribute")
		}
		if f.tags, err = tagList(v, k); err != nil {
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
