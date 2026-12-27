// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package awsrds is a dynamic host catalog plugin that lists AWS RDS database
// instances and clusters. It calls only rds:DescribeDBInstances and
// rds:DescribeDBClusters.
//
// A role is always assumed with an external id made from the id of the
// catalog's project, which the caller cannot choose, so the trust policy of a
// role can be limited to one project.
//
// It fails closed: unknown attributes are refused, a catalog needs a role to
// assume or static keys, and a listing that cannot be completed returns an
// error rather than a partial list. Errors never carry credentials or the text
// of an AWS error.
package awsrds

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	attrRegion  = "region"
	attrRoleArn = "role_arn"

	// externalIdPrefix and the project id make up the external id.
	externalIdPrefix = "hadd:"

	secretKeyId  = "access_key_id"
	secretAccess = "secret_access_key"

	attrTypes   = "resource_types"
	attrEngines = "engines"
	attrTags    = "tags"

	typeInstance = "instance"
	typeCluster  = "cluster"

	// maxResources bounds one listing of each resource type.
	maxResources = 10_000
)

var (
	regionRe  = regexp.MustCompile(`^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-[0-9]$`)
	roleRe    = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[\w+=,.@/-]{1,512}$`)
	projectRe = regexp.MustCompile(`^p_[0-9A-Za-z]{1,64}$`)
)

// API is the part of the RDS client the plugin uses.
type API interface {
	rds.DescribeDBInstancesAPIClient
	rds.DescribeDBClustersAPIClient
}

type settings struct {
	region, roleArn, externalId string
	keyId, secret               string
}

// Plugin implements the host plugin service.
type Plugin struct {
	plgpb.UnimplementedHostPluginServiceServer

	client func(context.Context, settings) (API, error)
}

// New returns the plugin.
func New() *Plugin {
	return &Plugin{client: func(ctx context.Context, s settings) (API, error) { return newClient(ctx, s) }}
}

var _ plgpb.HostPluginServiceServer = (*Plugin)(nil)

// newClient makes the RDS client. extra is used by tests.
func newClient(ctx context.Context, s settings, extra ...func(*config.LoadOptions) error) (API, error) {
	opts := append([]func(*config.LoadOptions) error{config.WithRegion(s.region)}, extra...)
	if s.keyId != "" {
		opts = append(opts, config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(s.keyId, s.secret, "")))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "cannot load the AWS configuration")
	}
	// Endpoints set in the environment or in shared files are not used, so
	// requests only go to AWS.
	cfg.BaseEndpoint = nil
	cfg.ConfigSources = nil
	if s.roleArn != "" {
		cfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), s.roleArn,
			func(o *stscreds.AssumeRoleOptions) {
				o.ExternalID = aws.String(s.externalId)
			}))
	}
	return rds.NewFromConfig(cfg), nil
}

func invalid(msg string) error { return status.Error(codes.InvalidArgument, msg) }

// stringFields reads a struct that may only hold the named string values.
func stringFields(s *structpb.Struct, what string, names ...string) (map[string]string, error) {
	out := map[string]string{}
	for k, v := range s.GetFields() {
		if !slices.Contains(names, k) {
			return nil, invalid("unknown " + what)
		}
		str, ok := v.GetKind().(*structpb.Value_StringValue)
		if !ok || str.StringValue == "" {
			return nil, invalid(what + " " + k + " must be a non-empty string")
		}
		out[k] = str.StringValue
	}
	return out, nil
}

// parseSettings reads a catalog's values. projectId is the scope id hadd sets
// on the catalog, never a value from its attributes.
func parseSettings(projectId string, attrs, secrets *structpb.Struct) (settings, error) {
	var s settings
	a, err := stringFields(attrs, "attribute", attrRegion, attrRoleArn)
	if err != nil {
		return s, err
	}
	sec, err := stringFields(secrets, "secret", secretKeyId, secretAccess)
	if err != nil {
		return s, err
	}
	s = settings{
		region: a[attrRegion], roleArn: a[attrRoleArn],
		keyId: sec[secretKeyId], secret: sec[secretAccess],
	}
	switch {
	case !regionRe.MatchString(s.region):
		return s, invalid("a valid region is required")
	case s.roleArn != "" && !roleRe.MatchString(s.roleArn):
		return s, invalid("role_arn is not an IAM role ARN")
	case s.roleArn != "" && !projectRe.MatchString(projectId):
		return s, invalid("a role can only be assumed for a catalog in a project")
	case (s.keyId == "") != (s.secret == ""):
		return s, invalid("access_key_id and secret_access_key must be set together")
	case s.roleArn == "" && s.keyId == "":
		return s, invalid("role_arn or static access keys are required")
	}
	if s.roleArn != "" {
		s.externalId = externalIdPrefix + projectId
	}
	return s, nil
}

// persisted holds the secrets to store. An empty struct removes stored ones.
func persisted(s settings) (*plgpb.HostCatalogPersisted, error) {
	m := map[string]any{}
	if s.keyId != "" {
		m[secretKeyId], m[secretAccess] = s.keyId, s.secret
	}
	st, err := structpb.NewStruct(m)
	if err != nil {
		return nil, status.Error(codes.Internal, "cannot store the secrets")
	}
	return &plgpb.HostCatalogPersisted{Secrets: st}, nil
}

// OnCreateCatalog validates a new catalog and returns the secrets to store.
func (p *Plugin) OnCreateCatalog(_ context.Context, req *plgpb.OnCreateCatalogRequest) (*plgpb.OnCreateCatalogResponse, error) {
	s, err := parseSettings(req.GetCatalog().GetScopeId(), req.GetCatalog().GetAttributes(), req.GetCatalog().GetSecrets())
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
// the update stay as they are, and an empty secrets object removes them.
func (p *Plugin) OnUpdateCatalog(_ context.Context, req *plgpb.OnUpdateCatalogRequest) (*plgpb.OnUpdateCatalogResponse, error) {
	secrets := req.GetNewCatalog().GetSecrets()
	if secrets == nil {
		secrets = req.GetPersisted().GetSecrets()
	}
	s, err := parseSettings(req.GetNewCatalog().GetScopeId(), req.GetNewCatalog().GetAttributes(), secrets)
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

type filter struct {
	types, engines []string
	tags           map[string]string
}

func strList(v *structpb.Value, name string) ([]string, error) {
	var values []*structpb.Value
	switch k := v.GetKind().(type) {
	case *structpb.Value_StringValue:
		values = []*structpb.Value{v}
	case *structpb.Value_ListValue:
		values = k.ListValue.GetValues()
	}
	var out []string
	for _, e := range values {
		str, ok := e.GetKind().(*structpb.Value_StringValue)
		if !ok || str.StringValue == "" {
			return nil, invalid(name + " must hold non-empty strings")
		}
		out = append(out, str.StringValue)
	}
	if len(out) == 0 {
		return nil, invalid(name + " must be a string or a non-empty list of strings")
	}
	return out, nil
}

func parseFilter(attrs *structpb.Struct) (filter, error) {
	f := filter{tags: map[string]string{}}
	for k, v := range attrs.GetFields() {
		list, err := strList(v, k)
		switch k {
		case attrTypes, attrEngines, attrTags:
			if err != nil {
				return f, err
			}
		default:
			return f, invalid("unknown set attribute")
		}
		for _, item := range list {
			switch k {
			case attrTypes:
				if item != typeInstance && item != typeCluster {
					return f, invalid("resource_types accepts instance and cluster")
				}
				f.types = append(f.types, item)
			case attrEngines:
				f.engines = append(f.engines, strings.ToLower(item))
			case attrTags:
				key, value, ok := strings.Cut(item, "=")
				if !ok || key == "" {
					return f, invalid("tags must be written as key=value")
				}
				if _, dup := f.tags[key]; dup {
					return f, invalid("a tag key is repeated")
				}
				f.tags[key] = value
			}
		}
	}
	if len(f.types) == 0 {
		f.types = []string{typeInstance, typeCluster}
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

type resource struct {
	kind, arn, name, engine, address string
	port                             int32
	tags                             []types.Tag
}

func (f filter) match(r resource) bool {
	if !slices.Contains(f.types, r.kind) {
		return false
	}
	if len(f.engines) > 0 && !slices.Contains(f.engines, strings.ToLower(r.engine)) {
		return false
	}
	for key, value := range f.tags {
		if !slices.ContainsFunc(r.tags, func(t types.Tag) bool {
			return aws.ToString(t.Key) == key && aws.ToString(t.Value) == value
		}) {
			return false
		}
	}
	return true
}
