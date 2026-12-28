// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package alicloudecs

import (
	"context"
	"errors"
	"testing"

	ecs "github.com/alibabacloud-go/ecs-20140526/v7/client"
	"github.com/alibabacloud-go/tea/dara"
	cpb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/hostcatalogs"
	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/hostsets"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

type fake struct {
	pages   [][]*instance
	failAt  string
	endless bool
}

func (f *fake) DescribeInstancesWithContext(_ context.Context, r *ecs.DescribeInstancesRequest, _ *dara.RuntimeOptions) (*ecs.DescribeInstancesResponse, error) {
	n := 0
	if r.NextToken != nil {
		n = 1
	}
	if f.failAt == "second page" && n == 1 {
		return nil, errors.New("secret detail")
	}
	if f.failAt == "no body" {
		return &ecs.DescribeInstancesResponse{}, nil
	}
	body := &ecs.DescribeInstancesResponseBody{Instances: &ecs.DescribeInstancesResponseBodyInstances{}}
	if f.endless {
		body.NextToken = dara.String("again")
	} else {
		body.Instances.Instance = f.pages[n]
		if n+1 < len(f.pages) {
			body.NextToken = dara.String("next")
		}
	}
	return &ecs.DescribeInstancesResponse{Body: body}, nil
}

func vm(id, state string, ips []string, tags ...string) *instance {
	i := &instance{
		InstanceId: dara.String(id), InstanceName: dara.String("name-" + id), Status: dara.String(state),
		VpcAttributes: &ecs.DescribeInstancesResponseBodyInstancesInstanceVpcAttributes{
			PrivateIpAddress: &ecs.DescribeInstancesResponseBodyInstancesInstanceVpcAttributesPrivateIpAddress{
				IpAddress: dara.StringSlice(ips),
			},
		},
		Tags: &ecs.DescribeInstancesResponseBodyInstancesInstanceTags{},
	}
	for n := 0; n+1 < len(tags); n += 2 {
		i.Tags.Tag = append(i.Tags.Tag, &ecs.DescribeInstancesResponseBodyInstancesInstanceTagsTag{
			TagKey: dara.String(tags[n]), TagValue: dara.String(tags[n+1]),
		})
	}
	return i
}

func newFake() *fake {
	a := vm("a", "Running", []string{"10.0.0.1"}, "role", "db")
	a.EipAddress = &ecs.DescribeInstancesResponseBodyInstancesInstanceEipAddress{IpAddress: dara.String("192.0.2.1")}
	return &fake{pages: [][]*instance{
		{a},
		{
			vm("b", "Running", []string{"10.0.0.2"}, "role", "web"),
			vm("stopped", "Stopped", []string{"10.0.0.3"}),
			vm("noaddress", "Running", nil),
		},
	}}
}

func attrs(t *testing.T, m map[string]any) *structpb.Struct {
	t.Helper()
	s, err := structpb.NewStruct(m)
	require.NoError(t, err)
	return s
}

func request(t *testing.T, sets ...map[string]any) *plgpb.ListHostsRequest {
	t.Helper()
	req := &plgpb.ListHostsRequest{Catalog: &cpb.HostCatalog{
		ScopeId: "p_1234567890",
		Attrs:   &cpb.HostCatalog_Attributes{Attributes: attrs(t, map[string]any{"region": "cn-hangzhou"})},
	}}
	for i, s := range sets {
		req.Sets = append(req.Sets, &pb.HostSet{
			Id:    []string{"hsplg_one", "hsplg_two"}[i],
			Attrs: &pb.HostSet_Attributes{Attributes: attrs(t, s)},
		})
	}
	return req
}

func plugin(f *fake) *Plugin {
	return New(func(context.Context, Settings) (API, error) { return f, nil })
}

func TestListHosts(t *testing.T) {
	res, err := plugin(newFake()).ListHosts(t.Context(), request(t, map[string]any{}, map[string]any{"tags": "role=db"}))
	require.NoError(t, err)
	require.Len(t, res.Hosts, 2)
	assert.Equal(t, "a", res.Hosts[0].ExternalId)
	assert.Equal(t, "name-a", res.Hosts[0].ExternalName)
	assert.Equal(t, []string{"10.0.0.1", "192.0.2.1"}, res.Hosts[0].IpAddresses)
	assert.Equal(t, []string{"hsplg_one", "hsplg_two"}, res.Hosts[0].SetIds)
	assert.Equal(t, "b", res.Hosts[1].ExternalId)
	assert.Equal(t, []string{"hsplg_one"}, res.Hosts[1].SetIds)
}

func TestListHosts_fails_whole(t *testing.T) {
	for _, step := range []string{"second page", "no body"} {
		t.Run(step, func(t *testing.T) {
			f := newFake()
			f.failAt = step
			res, err := plugin(f).ListHosts(t.Context(), request(t, map[string]any{}))
			assert.Nil(t, res)
			assert.Equal(t, codes.Unavailable, status.Code(err))
			assert.NotContains(t, err.Error(), "secret detail")
		})
	}
	f := newFake()
	f.endless = true
	_, err := plugin(f).ListHosts(t.Context(), request(t, map[string]any{}))
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))

	p := New(func(context.Context, Settings) (API, error) { return nil, errors.New("secret detail") })
	_, err = p.ListHosts(t.Context(), request(t, map[string]any{}))
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.NotContains(t, err.Error(), "secret detail")
}

func TestCatalogValidation(t *testing.T) {
	cases := map[string]struct {
		attrs, secrets map[string]any
		ok             bool
	}{
		"valid":           {attrs: map[string]any{"region": "ap-southeast-1"}, ok: true},
		"no attributes":   {},
		"unknown":         {attrs: map[string]any{"region": "cn-hangzhou", "endpoint": "x"}},
		"region host":     {attrs: map[string]any{"region": "example.com/x"}},
		"not a string":    {attrs: map[string]any{"region": 1}},
		"secrets refused": {attrs: map[string]any{"region": "cn-hangzhou"}, secrets: map[string]any{"access_key_secret": "fake"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := &cpb.HostCatalog{
				ScopeId: "p_1234567890",
				Attrs:   &cpb.HostCatalog_Attributes{Attributes: attrs(t, tc.attrs)},
				Secrets: attrs(t, tc.secrets),
			}
			p := plugin(newFake())
			_, createErr := p.OnCreateCatalog(t.Context(), &plgpb.OnCreateCatalogRequest{Catalog: c})
			_, updateErr := p.OnUpdateCatalog(t.Context(), &plgpb.OnUpdateCatalogRequest{NewCatalog: c})
			for _, err := range []error{createErr, updateErr} {
				if tc.ok {
					assert.NoError(t, err)
				} else {
					assert.Equal(t, codes.InvalidArgument, status.Code(err))
				}
			}
		})
	}
}

func TestSetValidation(t *testing.T) {
	for name, m := range map[string]map[string]any{
		"unknown":      {"status": "Running"},
		"no equals":    {"tags": "a"},
		"empty list":   {"tags": []any{}},
		"not a string": {"tags": []any{1}},
		"repeated":     {"tags": []any{"a=b", "a=c"}},
	} {
		t.Run(name, func(t *testing.T) {
			set := &pb.HostSet{Attrs: &pb.HostSet_Attributes{Attributes: attrs(t, m)}}
			_, err := plugin(newFake()).OnCreateSet(t.Context(), &plgpb.OnCreateSetRequest{Set: set})
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			_, err = plugin(newFake()).OnUpdateSet(t.Context(), &plgpb.OnUpdateSetRequest{NewSet: set})
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
		})
	}
}
