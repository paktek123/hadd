// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ocicompute

import (
	"context"
	"errors"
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

	p := New(func(context.Context, Settings) (API, error) { return nil, errors.New("secret detail") })
	_, err = p.ListHosts(t.Context(), request(t, map[string]any{}))
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.NotContains(t, err.Error(), "secret detail")
}

func TestCatalogValidation(t *testing.T) {
	good := map[string]any{"region": "us-gov-ashburn-1", "compartment_id": compartment}
	cases := map[string]struct {
		attrs, secrets map[string]any
		ok             bool
	}{
		"valid":           {attrs: good, ok: true},
		"no attributes":   {},
		"unknown":         {attrs: map[string]any{"region": "us-ashburn-1", "compartment_id": compartment, "endpoint": "x"}},
		"region host":     {attrs: map[string]any{"region": "example.com/x", "compartment_id": compartment}},
		"bad compartment": {attrs: map[string]any{"region": "us-ashburn-1", "compartment_id": "root"}},
		"not a string":    {attrs: map[string]any{"region": 1, "compartment_id": compartment}},
		"secrets refused": {attrs: good, secrets: map[string]any{"private_key": "fake"}},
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
