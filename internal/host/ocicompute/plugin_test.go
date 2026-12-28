// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ocicompute

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	cpb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/hostcatalogs"
	pb "github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/hostsets"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/oracle/oci-go-sdk/v65/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

const compartment = "ocid1.compartment.oc1..aaaaexample"

func ptr[T any](v T) *T { return &v }

type fake struct {
	instances   [][]core.Instance
	attachments []core.VnicAttachment
	vnics       map[string]core.Vnic
	fail        string
	endless     bool
}

func (f *fake) ListInstances(_ context.Context, r core.ListInstancesRequest) (core.ListInstancesResponse, error) {
	if f.fail == "instances" {
		return core.ListInstancesResponse{}, errors.New("secret detail")
	}
	if f.endless {
		return core.ListInstancesResponse{OpcNextPage: ptr("again")}, nil
	}
	n := 0
	if r.Page != nil {
		n = 1
	}
	res := core.ListInstancesResponse{Items: f.instances[n]}
	if n+1 < len(f.instances) {
		res.OpcNextPage = ptr("next")
	}
	return res, nil
}

func (f *fake) ListVnicAttachments(context.Context, core.ListVnicAttachmentsRequest) (core.ListVnicAttachmentsResponse, error) {
	if f.fail == "attachments" {
		return core.ListVnicAttachmentsResponse{}, errors.New("secret detail")
	}
	return core.ListVnicAttachmentsResponse{Items: f.attachments}, nil
}

func (f *fake) GetVnic(_ context.Context, r core.GetVnicRequest) (core.GetVnicResponse, error) {
	if f.fail == "vnic" {
		return core.GetVnicResponse{}, errors.New("secret detail")
	}
	return core.GetVnicResponse{Vnic: f.vnics[*r.VnicId]}, nil
}

func instance(id string, free map[string]string, env string) core.Instance {
	return core.Instance{
		Id: ptr(id), DisplayName: ptr("name-" + id), Shape: ptr("VM.Standard"),
		LifecycleState: core.InstanceLifecycleStateRunning,
		FreeformTags:   free,
		DefinedTags:    map[string]map[string]any{"ops": {"env": env}},
	}
}

func attached(instanceId, vnicId string) core.VnicAttachment {
	return core.VnicAttachment{InstanceId: ptr(instanceId), VnicId: ptr(vnicId), LifecycleState: core.VnicAttachmentLifecycleStateAttached}
}

func newFake() *fake {
	detached := attached("a", "gone")
	detached.LifecycleState = core.VnicAttachmentLifecycleStateDetached
	return &fake{
		instances: [][]core.Instance{
			{instance("a", map[string]string{"role": "db"}, "prod")},
			{instance("b", map[string]string{"role": "web"}, "dev"), instance("noaddress", nil, "prod")},
		},
		attachments: []core.VnicAttachment{attached("a", "second"), attached("a", "first"), detached, attached("b", "b1")},
		vnics: map[string]core.Vnic{
			"first":  {IsPrimary: ptr(true), PrivateIp: ptr("10.0.0.1"), PublicIp: ptr("192.0.2.1")},
			"second": {PrivateIp: ptr("10.0.1.1")},
			"b1":     {PrivateIp: ptr("10.0.0.2")},
		},
	}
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
		Attrs: &cpb.HostCatalog_Attributes{Attributes: attrs(t, map[string]any{
			"region": "eu-frankfurt-1", "compartment_id": compartment,
		})},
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

// testKey is made once per test run.
var testKey = sync.OnceValue(func() string {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
})

func secrets() map[string]any {
	return map[string]any{
		"tenancy": "ocid1.tenancy.oc1..aaaaexample", "user": "ocid1.user.oc1..aaaaexample",
		"fingerprint": "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff", "private_key": testKey(),
	}
}

func TestListHosts(t *testing.T) {
	res, err := plugin(newFake()).ListHosts(t.Context(), request(t,
		map[string]any{},
		map[string]any{"freeform_tags": "role=db", "defined_tags": []any{"ops.env=prod"}},
	))
	require.NoError(t, err)
	require.Len(t, res.Hosts, 2)
	assert.Equal(t, "a", res.Hosts[0].ExternalId)
	assert.Equal(t, "name-a", res.Hosts[0].ExternalName)
	assert.Equal(t, []string{"10.0.0.1", "192.0.2.1", "10.0.1.1"}, res.Hosts[0].IpAddresses)
	assert.Equal(t, []string{"hsplg_one", "hsplg_two"}, res.Hosts[0].SetIds)
	assert.Equal(t, "b", res.Hosts[1].ExternalId)
	assert.Equal(t, []string{"hsplg_one"}, res.Hosts[1].SetIds)
}

func TestListHosts_fails_whole(t *testing.T) {
	for _, step := range []string{"instances", "attachments", "vnic"} {
		t.Run(step, func(t *testing.T) {
			f := newFake()
			f.fail = step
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
	good := map[string]any{"region": "us-gov-ashburn-1", "compartment_id": compartment}
	with := func(k string, v any) map[string]any {
		m := secrets()
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	cases := map[string]struct {
		attrs, secrets map[string]any
		ok             bool
	}{
		"valid":           {attrs: good, secrets: secrets(), ok: true},
		"no attributes":   {secrets: secrets()},
		"no secrets":      {attrs: good},
		"unknown":         {attrs: map[string]any{"region": "us-ashburn-1", "compartment_id": compartment, "endpoint": "x"}, secrets: secrets()},
		"region host":     {attrs: map[string]any{"region": "example.com/x", "compartment_id": compartment}, secrets: secrets()},
		"bad compartment": {attrs: map[string]any{"region": "us-ashburn-1", "compartment_id": "root"}, secrets: secrets()},
		"not a string":    {attrs: map[string]any{"region": 1, "compartment_id": compartment}, secrets: secrets()},
		"unknown secret":  {attrs: good, secrets: with("security_token", "fake")},
		"no user":         {attrs: good, secrets: with("user", nil)},
		"bad tenancy":     {attrs: good, secrets: with("tenancy", "fake")},
		"bad fingerprint": {attrs: good, secrets: with("fingerprint", "fake")},
		"bad key":         {attrs: good, secrets: with("private_key", "fake")},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := &cpb.HostCatalog{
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
	// An update without secrets keeps the stored ones.
	res, err := plugin(newFake()).OnUpdateCatalog(t.Context(), &plgpb.OnUpdateCatalogRequest{
		NewCatalog: &cpb.HostCatalog{Attrs: &cpb.HostCatalog_Attributes{Attributes: attrs(t, good)}},
		Persisted:  &plgpb.HostCatalogPersisted{Secrets: attrs(t, secrets())},
	})
	require.NoError(t, err)
	assert.Equal(t, secrets(), res.GetPersisted().GetSecrets().AsMap())
}

func TestClient(t *testing.T) {
	s, err := parseSettings(
		attrs(t, map[string]any{"region": "eu-frankfurt-1", "compartment_id": compartment}), attrs(t, secrets()))
	require.NoError(t, err)
	api, err := newClient(t.Context(), s)
	require.NoError(t, err)
	c := api.(client)
	assert.Contains(t, c.Host, "https://iaas.eu-frankfurt-1.")
	assert.IsType(t, guard{}, c.HTTPClient)
	assert.IsType(t, guard{}, c.network.HTTPClient)

	for _, url := range []string{"http://iaas.eu-frankfurt-1.oraclecloud.com/", "https://example.com/", "https://oraclecloud.com.example.com/"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		require.NoError(t, err)
		res, err := newGuard().Do(req)
		if res != nil {
			res.Body.Close()
		}
		assert.ErrorContains(t, err, "outside OCI", url)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestRealClient runs the SDK against a fake transport.
func TestRealClient(t *testing.T) {
	var seen []string
	p := &Plugin{client: func(ctx context.Context, s settings) (API, error) {
		api, err := newClient(ctx, s)
		if err != nil {
			return nil, err
		}
		fakeGuard := guard{next: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			assert.Contains(t, r.Header.Get("Authorization"), "Signature ")
			seen = append(seen, r.URL.Host+r.URL.Path)
			body := `[]`
			switch {
			case strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/instances"):
				body = `[{"id":"a","lifecycleState":"RUNNING","displayName":"one"}]`
			case strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/vnicAttachments"):
				body = `[{"instanceId":"a","vnicId":"v","lifecycleState":"ATTACHED"}]`
			case strings.Contains(r.URL.Path, "/vnics/"):
				body = `{"privateIp":"10.0.0.1"}`
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		})}}
		c := api.(client)
		c.HTTPClient, c.network.HTTPClient = fakeGuard, fakeGuard
		return c, nil
	}}
	res, err := p.ListHosts(t.Context(), request(t, map[string]any{}))
	require.NoError(t, err)
	require.Len(t, res.Hosts, 1)
	assert.Equal(t, []string{"10.0.0.1"}, res.Hosts[0].IpAddresses)
	require.Len(t, seen, 3)
	for _, u := range seen {
		assert.Contains(t, u, "iaas.eu-frankfurt-1.oraclecloud.com/")
	}
}

func TestSetValidation(t *testing.T) {
	for name, m := range map[string]map[string]any{
		"unknown":      {"tags": "a=b"},
		"no equals":    {"freeform_tags": "a"},
		"empty list":   {"freeform_tags": []any{}},
		"not a string": {"freeform_tags": []any{1}},
		"repeated":     {"freeform_tags": []any{"a=b", "a=c"}},
		"no namespace": {"defined_tags": "env=prod"},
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
