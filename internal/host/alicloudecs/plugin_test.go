// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package alicloudecs

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	cpb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/hostcatalogs"
	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/hostsets"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

type instance = ecs.Instance

type fake struct {
	pages   [][]instance
	failAt  string
	endless bool
}

func (f *fake) DescribeInstances(r *ecs.DescribeInstancesRequest) (*ecs.DescribeInstancesResponse, error) {
	n := 0
	if r.NextToken != "" {
		n = 1
	}
	if f.failAt == "second page" && n == 1 {
		return nil, errors.New("secret detail")
	}
	res := ecs.CreateDescribeInstancesResponse()
	if f.failAt == "no body" {
		return res, nil
	}
	res.RequestId = "request"
	if f.endless {
		res.NextToken = "again"
		return res, nil
	}
	res.Instances.Instance = f.pages[n]
	if n+1 < len(f.pages) {
		res.NextToken = "next"
	}
	return res, nil
}

func vm(id, state string, ips []string, tags ...string) instance {
	i := instance{InstanceId: id, InstanceName: "name-" + id, Status: state}
	i.VpcAttributes.PrivateIpAddress.IpAddress = ips
	for n := 0; n+1 < len(tags); n += 2 {
		i.Tags.Tag = append(i.Tags.Tag, ecs.Tag{TagKey: tags[n], TagValue: tags[n+1]})
	}
	return i
}

func newFake() *fake {
	a := vm("a", "Running", []string{"10.0.0.1"}, "role", "db")
	a.EipAddress.IpAddress = "192.0.2.1"
	return &fake{pages: [][]instance{
		{a},
		{
			vm("b", "Running", []string{"10.0.0.2"}, "role", "web"),
			vm("stopped", "Stopped", []string{"10.0.0.3"}),
			vm("noaddress", "Running", nil),
		},
	}}
}

func secrets() map[string]any {
	return map[string]any{"access_key_id": "fakeid", "access_key_secret": "fake"}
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
	}, Persisted: &plgpb.HostCatalogPersisted{Secrets: attrs(t, secrets())}}
	for i, s := range sets {
		req.Sets = append(req.Sets, &pb.HostSet{
			Id:    []string{"hsplg_one", "hsplg_two"}[i],
			Attrs: &pb.HostSet_Attributes{Attributes: attrs(t, s)},
		})
	}
	return req
}

func plugin(f *fake) *Plugin {
	return &Plugin{client: func(context.Context, settings) (API, error) { return f, nil }}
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

	p := &Plugin{client: func(context.Context, settings) (API, error) { return nil, errors.New("secret detail") }}
	_, err = p.ListHosts(t.Context(), request(t, map[string]any{}))
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.NotContains(t, err.Error(), "secret detail")
}

func TestCatalogValidation(t *testing.T) {
	good := map[string]any{"region": "ap-southeast-1"}
	role := map[string]any{"region": "cn-hangzhou", "role_arn": "acs:ram::1234567890123456:role/ecs-list"}
	cases := map[string]struct {
		attrs, secrets map[string]any
		scope          string
		ok             bool
	}{
		"valid":            {attrs: good, secrets: secrets(), ok: true},
		"role":             {attrs: role, secrets: secrets(), ok: true},
		"role, no keys":    {attrs: role},
		"role, no project": {attrs: role, secrets: secrets(), scope: "o_1234567890"},
		"bad role":         {attrs: map[string]any{"region": "cn-hangzhou", "role_arn": "admin"}, secrets: secrets()},
		"typed external":   {attrs: map[string]any{"region": "cn-hangzhou", "role_external_id": "hadd:p_other"}, secrets: secrets()},
		"no attributes":    {secrets: secrets()},
		"no secrets":       {attrs: good},
		"half a key":       {attrs: good, secrets: map[string]any{"access_key_id": "fakeid"}},
		"unknown secret":   {attrs: good, secrets: map[string]any{"access_key_id": "fakeid", "access_key_secret": "fake", "token": "fake"}},
		"unknown":          {attrs: map[string]any{"region": "cn-hangzhou", "endpoint": "x"}, secrets: secrets()},
		"region host":      {attrs: map[string]any{"region": "example.com/x"}, secrets: secrets()},
		"not a string":     {attrs: map[string]any{"region": 1}, secrets: secrets()},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			scope := tc.scope
			if scope == "" {
				scope = "p_1234567890"
			}
			c := &cpb.HostCatalog{
				ScopeId: scope,
				Attrs:   &cpb.HostCatalog_Attributes{Attributes: attrs(t, tc.attrs)},
				Secrets: attrs(t, tc.secrets),
			}
			p := plugin(newFake())
			created, createErr := p.OnCreateCatalog(t.Context(), &plgpb.OnCreateCatalogRequest{Catalog: c})
			_, updateErr := p.OnUpdateCatalog(t.Context(), &plgpb.OnUpdateCatalogRequest{NewCatalog: c})
			for _, err := range []error{createErr, updateErr} {
				if tc.ok {
					require.NoError(t, err)
					assert.Equal(t, tc.secrets, created.GetPersisted().GetSecrets().AsMap())
				} else {
					assert.Equal(t, codes.InvalidArgument, status.Code(err))
				}
			}
		})
	}
}

func TestClient(t *testing.T) {
	role := map[string]any{"region": "cn-hangzhou", "role_arn": "acs:ram::1234567890123456:role/ecs-list"}
	s, err := parseSettings("p_1234567890", attrs(t, role), attrs(t, secrets()))
	require.NoError(t, err)
	r := assumeRoleRequest(s)
	assert.Equal(t, "hadd:p_1234567890", r.ExternalId)
	assert.Equal(t, "HTTPS", r.Scheme)
	assert.Equal(t, "sts.aliyuncs.com", r.Domain)

	for _, url := range []string{"http://ecs.aliyuncs.com/", "https://example.com/", "https://aliyuncs.com.example.com/"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		require.NoError(t, err)
		res, err := config(t.Context()).Transport.RoundTrip(req)
		if res != nil {
			res.Body.Close()
		}
		assert.ErrorContains(t, err, "outside Alibaba Cloud", url)
	}

	old := transport
	t.Cleanup(func() { transport = old })
	transport = roundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusFound, Body: http.NoBody}, nil
	})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://ecs.aliyuncs.com/", nil)
	require.NoError(t, err)
	res, err := config(t.Context()).Transport.RoundTrip(req)
	if res != nil {
		res.Body.Close()
	}
	assert.ErrorContains(t, err, "refused a redirect")

	s.roleArn = ""
	api, err := newClient(t.Context(), s)
	require.NoError(t, err)
	assert.NotNil(t, api)

	t.Setenv("DEBUG", "sdk")
	_, err = newClient(t.Context(), s)
	assert.Error(t, err)
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestRealClient runs the SDK against a fake transport.
func TestRealClient(t *testing.T) {
	var seen []string
	old := transport
	t.Cleanup(func() { transport = old })
	transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		action := r.URL.Query().Get("Action")
		seen = append(seen, r.URL.Scheme+" "+r.URL.Host+" "+action+" "+r.URL.Query().Get("ExternalId"))
		body := `{"RequestId":"r","Instances":{"Instance":[{"InstanceId":"i-1","Status":"Running",` +
			`"VpcAttributes":{"PrivateIpAddress":{"IpAddress":["10.0.0.1"]}}}]}}`
		if action == "AssumeRole" {
			body = `{"RequestId":"r","Credentials":{"AccessKeyId":"STS.fake","AccessKeySecret":"fake","SecurityToken":"fake"}}`
		}
		return &http.Response{
			StatusCode: http.StatusOK, Proto: "HTTP/1.1",
			Header: http.Header{"Content-Type": {"application/json"}},
			Body:   io.NopCloser(strings.NewReader(body)),
		}, nil
	})

	req := request(t, map[string]any{})
	req.Catalog.Attrs = &cpb.HostCatalog_Attributes{Attributes: attrs(t, map[string]any{
		"region": "cn-hangzhou", "role_arn": "acs:ram::1234567890123456:role/ecs-list",
	})}
	res, err := New().ListHosts(t.Context(), req)
	require.NoError(t, err)
	require.Len(t, res.Hosts, 1)
	assert.Equal(t, []string{"10.0.0.1"}, res.Hosts[0].IpAddresses)
	require.Len(t, seen, 2)
	assert.Equal(t, "https sts.aliyuncs.com AssumeRole hadd:p_1234567890", seen[0])
	assert.Regexp(t, `^https ecs[.a-z0-9-]*\.aliyuncs\.com DescribeInstances $`, seen[1])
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
