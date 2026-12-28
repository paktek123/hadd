// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package alicloudecs

import (
	"context"
	"slices"

	ecs "github.com/alibabacloud-go/ecs-20140526/v7/client"
	"github.com/alibabacloud-go/tea/dara"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// maxResources bounds one listing of instances.
	maxResources = 10_000
	// pageSize is the largest page ECS returns.
	pageSize = 100

	statusRunning = "Running"
)

var (
	errListing = status.Error(codes.Unavailable, "cannot list the ECS instances")
	errTooMany = status.Error(codes.ResourceExhausted, "too many ECS instances to list")
)

// API is the part of the ECS client the plugin uses.
type API interface {
	DescribeInstancesWithContext(context.Context, *ecs.DescribeInstancesRequest, *dara.RuntimeOptions) (*ecs.DescribeInstancesResponse, error)
}

type instance = ecs.DescribeInstancesResponseBodyInstancesInstance

func instances(ctx context.Context, api API, region string) ([]*instance, error) {
	var out []*instance
	var token *string
	for seen := 0; ; {
		res, err := api.DescribeInstancesWithContext(ctx, &ecs.DescribeInstancesRequest{
			RegionId:   dara.String(region),
			Status:     dara.String(statusRunning),
			MaxResults: dara.Int32(pageSize),
			NextToken:  token,
		}, &dara.RuntimeOptions{})
		// A response without a list is not an empty region.
		if err != nil || res == nil || res.Body == nil || res.Body.Instances == nil {
			return nil, errListing
		}
		items := res.Body.Instances.Instance
		if seen += max(len(items), 1); seen > maxResources {
			return nil, errTooMany
		}
		out = append(out, items...)
		if dara.StringValue(res.Body.NextToken) == "" {
			return out, nil
		}
		token = res.Body.NextToken
	}
}

func (f filter) match(i *instance) bool {
	for key, value := range f.tags {
		if i.Tags == nil || !slices.ContainsFunc(i.Tags.Tag, func(t *ecs.DescribeInstancesResponseBodyInstancesInstanceTagsTag) bool {
			return t != nil && dara.StringValue(t.TagKey) == key && dara.StringValue(t.TagValue) == value
		}) {
			return false
		}
	}
	return true
}

// addresses returns the private addresses of an instance, then its public
// ones.
func addresses(i *instance) []string {
	var found []*string
	if v := i.VpcAttributes; v != nil && v.PrivateIpAddress != nil {
		found = append(found, v.PrivateIpAddress.IpAddress...)
	}
	if v := i.InnerIpAddress; v != nil {
		found = append(found, v.IpAddress...)
	}
	if v := i.EipAddress; v != nil {
		found = append(found, v.IpAddress)
	}
	if v := i.PublicIpAddress; v != nil {
		found = append(found, v.IpAddress...)
	}
	if v := i.NetworkInterfaces; v != nil {
		for _, n := range v.NetworkInterface {
			if n == nil || n.Ipv6Sets == nil {
				continue
			}
			for _, a := range n.Ipv6Sets.Ipv6Set {
				if a != nil {
					found = append(found, a.Ipv6Address)
				}
			}
		}
	}
	var out []string
	for _, p := range found {
		if a := dara.StringValue(p); a != "" && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// ListHosts returns the running instances that match at least one set.
func (p *Plugin) ListHosts(ctx context.Context, req *plgpb.ListHostsRequest) (*plgpb.ListHostsResponse, error) {
	c := req.GetCatalog()
	s, err := parseSettings(c.GetScopeId(), c.GetAttributes(), req.GetPersisted().GetSecrets())
	if err != nil {
		return nil, err
	}
	filters := make([]filter, len(req.GetSets()))
	for n, set := range req.GetSets() {
		if filters[n], err = parseFilter(set.GetAttributes()); err != nil {
			return nil, err
		}
	}
	if len(filters) == 0 {
		return &plgpb.ListHostsResponse{}, nil
	}
	api, err := p.client(ctx, s)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "cannot create the ECS client")
	}
	found, err := instances(ctx, api, s.Region)
	if err != nil {
		return nil, err
	}

	res := &plgpb.ListHostsResponse{}
	for _, i := range found {
		if i == nil || dara.StringValue(i.InstanceId) == "" || dara.StringValue(i.Status) != statusRunning {
			continue
		}
		var setIds []string
		for n, set := range req.GetSets() {
			if filters[n].match(i) {
				setIds = append(setIds, set.GetId())
			}
		}
		ips := addresses(i)
		if len(setIds) == 0 || len(ips) == 0 {
			continue
		}
		res.Hosts = append(res.Hosts, &plgpb.ListHostsResponseHost{
			ExternalId:   dara.StringValue(i.InstanceId),
			ExternalName: dara.StringValue(i.InstanceName),
			Description:  "Alibaba Cloud ECS instance, type " + dara.StringValue(i.InstanceType),
			IpAddresses:  ips,
			SetIds:       setIds,
		})
	}
	return res, nil
}
