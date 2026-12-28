// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ocicompute

import (
	"context"
	"slices"

	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/oracle/oci-go-sdk/v65/core"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// maxResources bounds one listing of instances and of VNIC attachments.
const maxResources = 10_000

var (
	errListing = status.Error(codes.Unavailable, "cannot list the OCI resources")
	errTooMany = status.Error(codes.ResourceExhausted, "too many OCI resources to list")
)

// API is the part of the OCI compute and virtual network clients the plugin
// uses.
type API interface {
	ListInstances(context.Context, core.ListInstancesRequest) (core.ListInstancesResponse, error)
	ListVnicAttachments(context.Context, core.ListVnicAttachmentsRequest) (core.ListVnicAttachmentsResponse, error)
	GetVnic(context.Context, core.GetVnicRequest) (core.GetVnicResponse, error)
}

func str(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// pages reads every page of a listing.
func pages[T any](fetch func(page *string) ([]T, *string, error)) ([]T, error) {
	var out []T
	var page *string
	for seen := 0; ; {
		items, next, err := fetch(page)
		if err != nil {
			return nil, errListing
		}
		if seen += max(len(items), 1); seen > maxResources {
			return nil, errTooMany
		}
		out = append(out, items...)
		if str(next) == "" {
			return out, nil
		}
		page = next
	}
}

func (f filter) match(i core.Instance) bool {
	for key, value := range f.freeform {
		if got, ok := i.FreeformTags[key]; !ok || got != value {
			return false
		}
	}
	for key, value := range f.defined {
		if !hasDefinedTag(i.DefinedTags, key, value) {
			return false
		}
	}
	return true
}

// hasDefinedTag looks for key, written as namespace.key, by joining each
// namespace and name and comparing the whole.
func hasDefinedTag(tags map[string]map[string]any, key, value string) bool {
	for ns, kv := range tags {
		for name, v := range kv {
			if got, ok := v.(string); ok && ns+"."+name == key && got == value {
				return true
			}
		}
	}
	return false
}

// addresses returns the addresses of the attached VNICs of an instance, those
// of the primary VNIC first.
func addresses(ctx context.Context, api API, vnicIds []string) ([]string, error) {
	var primary, other []string
	for _, id := range vnicIds {
		res, err := api.GetVnic(ctx, core.GetVnicRequest{VnicId: &id})
		if err != nil {
			return nil, errListing
		}
		v := res.Vnic
		found := append([]string{str(v.PrivateIp), str(v.PublicIp)}, v.Ipv6Addresses...)
		if v.IsPrimary != nil && *v.IsPrimary {
			primary = append(primary, found...)
		} else {
			other = append(other, found...)
		}
	}
	var out []string
	for _, a := range append(primary, other...) {
		if a != "" && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}

// ListHosts returns the running instances that match at least one set.
func (p *Plugin) ListHosts(ctx context.Context, req *plgpb.ListHostsRequest) (*plgpb.ListHostsResponse, error) {
	c := req.GetCatalog()
	s, err := parseSettings(c.GetScopeId(), c.GetAttributes(), req.GetPersisted().GetSecrets())
	if err != nil {
		return nil, err
	}
	filters := make([]filter, len(req.GetSets()))
	for i, set := range req.GetSets() {
		if filters[i], err = parseFilter(set.GetAttributes()); err != nil {
			return nil, err
		}
	}
	if len(filters) == 0 {
		return &plgpb.ListHostsResponse{}, nil
	}
	api, err := p.client(ctx, s)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "cannot create the OCI client")
	}

	instances, err := pages(func(page *string) ([]core.Instance, *string, error) {
		res, err := api.ListInstances(ctx, core.ListInstancesRequest{
			CompartmentId:  &s.CompartmentId,
			LifecycleState: core.InstanceLifecycleStateRunning,
			Page:           page,
		})
		return res.Items, res.OpcNextPage, err
	})
	if err != nil {
		return nil, err
	}
	attachments, err := pages(func(page *string) ([]core.VnicAttachment, *string, error) {
		res, err := api.ListVnicAttachments(ctx, core.ListVnicAttachmentsRequest{
			CompartmentId: &s.CompartmentId,
			Page:          page,
		})
		return res.Items, res.OpcNextPage, err
	})
	if err != nil {
		return nil, err
	}
	vnics := map[string][]string{}
	for _, a := range attachments {
		if a.LifecycleState == core.VnicAttachmentLifecycleStateAttached && str(a.VnicId) != "" {
			vnics[str(a.InstanceId)] = append(vnics[str(a.InstanceId)], str(a.VnicId))
		}
	}

	res := &plgpb.ListHostsResponse{}
	for _, i := range instances {
		if str(i.Id) == "" || i.LifecycleState != core.InstanceLifecycleStateRunning {
			continue
		}
		var setIds []string
		for n, set := range req.GetSets() {
			if filters[n].match(i) {
				setIds = append(setIds, set.GetId())
			}
		}
		if len(setIds) == 0 {
			continue
		}
		ips, err := addresses(ctx, api, vnics[str(i.Id)])
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			continue
		}
		res.Hosts = append(res.Hosts, &plgpb.ListHostsResponseHost{
			ExternalId:   str(i.Id),
			ExternalName: str(i.DisplayName),
			Description:  "OCI Compute instance, shape " + str(i.Shape),
			IpAddresses:  ips,
			SetIds:       setIds,
		})
	}
	return res, nil
}
