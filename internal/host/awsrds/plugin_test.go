// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package awsrds

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/hostcatalogs"
	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/hostsets"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

type fakeAPI struct{ err error }

func (f fakeAPI) DescribeDBInstances(_ context.Context, in *rds.DescribeDBInstancesInput, _ ...func(*rds.Options)) (*rds.DescribeDBInstancesOutput, error) {
	if in.Marker == nil {
		return &rds.DescribeDBInstancesOutput{Marker: aws.String("next"), DBInstances: []types.DBInstance{
			{
				DBInstanceArn: aws.String("arn:db:one"), DBInstanceIdentifier: aws.String("one"), Engine: aws.String("postgres"),
				Endpoint: &types.Endpoint{Address: aws.String("one.example"), Port: aws.Int32(5432)},
				TagList:  []types.Tag{{Key: aws.String("env"), Value: aws.String("prod")}},
			},
			{DBInstanceArn: aws.String("arn:db:new"), Engine: aws.String("postgres")},
		}}, nil
	}
	return &rds.DescribeDBInstancesOutput{DBInstances: []types.DBInstance{{
		DBInstanceArn: aws.String("arn:db:two"), DBInstanceIdentifier: aws.String("two"), Engine: aws.String("mysql"),
		Endpoint: &types.Endpoint{Address: aws.String("two.example"), Port: aws.Int32(3306)},
	}}}, nil
}

func (f fakeAPI) DescribeDBClusters(context.Context, *rds.DescribeDBClustersInput, ...func(*rds.Options)) (*rds.DescribeDBClustersOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &rds.DescribeDBClustersOutput{DBClusters: []types.DBCluster{{
		DBClusterArn: aws.String("arn:cluster:c"), DBClusterIdentifier: aws.String("c"), Engine: aws.String("aurora-postgresql"),
		Endpoint: aws.String("c.example"), ReaderEndpoint: aws.String("c-ro.example"), Port: aws.Int32(5432),
	}}}, nil
}

func obj(t *testing.T, m map[string]any) *structpb.Struct {
	s, err := structpb.NewStruct(m)
	require.NoError(t, err)
	return s
}

func catalog(t *testing.T, attrs, secrets map[string]any) *hostcatalogs.HostCatalog {
	c := &hostcatalogs.HostCatalog{ScopeId: "p_1234567890", Attrs: &hostcatalogs.HostCatalog_Attributes{Attributes: obj(t, attrs)}}
	if secrets != nil {
		c.Secrets = obj(t, secrets)
	}
	return c
}

func set(t *testing.T, id string, attrs map[string]any) *hostsets.HostSet {
	return &hostsets.HostSet{Id: id, Attrs: &hostsets.HostSet_Attributes{Attributes: obj(t, attrs)}}
}

var (
	role = map[string]any{"region": "eu-west-1", "role_arn": "arn:aws:iam::123456789012:role/rds-list"}
	keys = map[string]any{"access_key_id": "AKIAFAKE", "secret_access_key": "fake-secret"}
)

func TestCatalog(t *testing.T) {
	t.Parallel()
	ctx, p := context.Background(), New()

	res, err := p.OnCreateCatalog(ctx, &plgpb.OnCreateCatalogRequest{Catalog: catalog(t, role, nil)})
	require.NoError(t, err)
	assert.Empty(t, res.GetPersisted().GetSecrets().GetFields())

	res, err = p.OnCreateCatalog(ctx, &plgpb.OnCreateCatalogRequest{Catalog: catalog(t, map[string]any{"region": "us-gov-west-1"}, keys)})
	require.NoError(t, err)
	assert.Equal(t, keys, res.GetPersisted().GetSecrets().AsMap())

	// An update without secrets keeps the stored ones.
	upd, err := p.OnUpdateCatalog(ctx, &plgpb.OnUpdateCatalogRequest{
		NewCatalog: catalog(t, map[string]any{"region": "us-east-1"}, nil), Persisted: res.GetPersisted(),
	})
	require.NoError(t, err)
	assert.Equal(t, keys, upd.GetPersisted().GetSecrets().AsMap())

	// Removing the keys needs a role.
	_, err = p.OnUpdateCatalog(ctx, &plgpb.OnUpdateCatalogRequest{
		NewCatalog: catalog(t, map[string]any{"region": "us-east-1"}, map[string]any{}), Persisted: res.GetPersisted(),
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	for name, c := range map[string]*hostcatalogs.HostCatalog{
		"no credential":      catalog(t, map[string]any{"region": "eu-west-1"}, nil),
		"no region":          catalog(t, map[string]any{"role_arn": role["role_arn"]}, nil),
		"region with a host": catalog(t, map[string]any{"region": "x.evil.test/#"}, keys),
		"not a role":         catalog(t, map[string]any{"region": "eu-west-1", "role_arn": "admin"}, nil),
		"unknown attribute":  catalog(t, map[string]any{"region": "eu-west-1", "endpoint_url": "http://evil.test"}, keys),
		"half a key":         catalog(t, role, map[string]any{"access_key_id": "AKIAFAKE"}),
		"unknown secret":     catalog(t, role, map[string]any{"session_token": "fake"}),
		"chosen external id": catalog(t, map[string]any{"region": "eu-west-1", "role_arn": role["role_arn"], "role_external_id": "hadd:p_other00000"}, nil),
	} {
		_, err := p.OnCreateCatalog(ctx, &plgpb.OnCreateCatalogRequest{Catalog: c})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), name)
	}
}

// The external id comes from the project hadd put the catalog in.
func TestExternalId(t *testing.T) {
	t.Parallel()
	s, err := parseSettings("p_teamB00000", obj(t, role), nil)
	require.NoError(t, err)
	assert.Equal(t, "hadd:p_teamB00000", s.externalId)

	for _, scope := range []string{"", "global", "o_1234567890", "p_", "p_a b"} {
		_, err := parseSettings(scope, obj(t, role), nil)
		assert.Equal(t, codes.InvalidArgument, status.Code(err), scope)
	}

	var used []string
	p := &Plugin{client: func(_ context.Context, s settings) (API, error) {
		used = append(used, s.externalId)
		return fakeAPI{}, nil
	}}
	c := catalog(t, role, nil)
	c.ScopeId = "p_teamA00000"
	_, err = p.ListHosts(context.Background(), &plgpb.ListHostsRequest{
		Catalog: c, Sets: []*hostsets.HostSet{set(t, "all", map[string]any{})},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"hadd:p_teamA00000"}, used)
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) Do(r *http.Request) (*http.Response, error) { return f(r) }

// The AssumeRole request on the wire carries the external id.
func TestAssumeRoleRequest(t *testing.T) {
	t.Parallel()
	var sent url.Values
	stop := errors.New("stop")
	api, err := newClient(context.Background(), settings{
		region: "eu-west-1", keyId: "AKIAFAKE", secret: "fake-secret",
		roleArn: "arn:aws:iam::123456789012:role/rds-list", externalId: "hadd:p_1234567890",
	}, config.WithRetryMaxAttempts(1), config.WithHTTPClient(transport(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		sent, err = url.ParseQuery(string(body))
		require.NoError(t, err)
		return nil, stop
	})))
	require.NoError(t, err)
	_, err = api.DescribeDBInstances(context.Background(), &rds.DescribeDBInstancesInput{})
	require.Error(t, err)
	assert.Equal(t, "AssumeRole", sent.Get("Action"))
	assert.Equal(t, "hadd:p_1234567890", sent.Get("ExternalId"))
}

func TestSetFilters(t *testing.T) {
	t.Parallel()
	for name, attrs := range map[string]map[string]any{
		"unknown":      {"vpc": "x"},
		"bad type":     {"resource_types": "snapshot"},
		"empty list":   {"engines": []any{}},
		"number":       {"engines": 1},
		"bad tag":      {"tags": "prod"},
		"repeated tag": {"tags": []any{"a=1", "a=2"}},
	} {
		_, err := New().OnCreateSet(context.Background(), &plgpb.OnCreateSetRequest{Set: set(t, "s", attrs)})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), name)
	}
}

func TestListHosts(t *testing.T) {
	t.Parallel()
	p := &Plugin{client: func(context.Context, settings) (API, error) { return fakeAPI{}, nil }}
	req := &plgpb.ListHostsRequest{
		Catalog: catalog(t, role, nil),
		Sets: []*hostsets.HostSet{
			set(t, "prod", map[string]any{"tags": "env=prod"}),
			set(t, "mysql", map[string]any{"engines": []any{"MySQL"}}),
			set(t, "clusters", map[string]any{"resource_types": "cluster"}),
		},
	}
	res, err := p.ListHosts(context.Background(), req)
	require.NoError(t, err)
	got := map[string][]string{}
	for _, h := range res.GetHosts() {
		got[h.GetExternalId()+" "+h.GetDnsNames()[0]] = h.GetSetIds()
	}
	assert.Equal(t, map[string][]string{
		"arn:db:one one.example":  {"prod"},
		"arn:db:two two.example":  {"mysql"},
		"arn:cluster:c c.example": {"clusters"},
	}, got)

	// A failed call gives no partial list and no AWS error text.
	p.client = func(context.Context, settings) (API, error) {
		return fakeAPI{err: errors.New("AccessDenied: CANARY")}, nil
	}
	res, err = p.ListHosts(context.Background(), req)
	require.Error(t, err)
	assert.Nil(t, res)
	assert.NotContains(t, err.Error(), "CANARY")
}

func TestNewClient(t *testing.T) {
	t.Setenv("AWS_ENDPOINT_URL", "http://evil.test")
	t.Setenv("AWS_ENDPOINT_URL_RDS", "http://evil.test")
	api, err := newClient(context.Background(), settings{region: "eu-west-1", keyId: "AKIAFAKE", secret: "fake-secret"})
	require.NoError(t, err)
	o := api.(*rds.Client).Options()
	assert.Nil(t, o.BaseEndpoint)
}
