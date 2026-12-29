// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package alicloudecs

import (
	"context"
	"slices"

	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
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
	DescribeInstances(*ecs.DescribeInstancesRequest) (*ecs.DescribeInstancesResponse, error)
}

func instances(api API, region string) ([]ecs.Instance, error) {
	var out []ecs.Instance
	token := ""
	for seen := 0; ; {
		req := ecs.CreateDescribeInstancesRequest()
		req.Scheme = requests.HTTPS
		req.RegionId = region
		req.Status = statusRunning
		req.MaxResults = requests.NewInteger(pageSize)
		req.NextToken = token
		res, err := api.DescribeInstances(req)
		// A response without a request id is not an empty region.
		if err != nil || res == nil || res.RequestId == "" {
			return nil, errListing
		}
		items := res.Instances.Instance
		if seen += max(len(items), 1); seen > maxResources {
			return nil, errTooMany
		}
		out = append(out, items...)
		if res.NextToken == "" {
			return out, nil
		}
		token = res.NextToken
	}
}

func (f filter) match(i ecs.Instance) bool {
	for key, value := range f.tags {
		if !slices.ContainsFunc(i.Tags.Tag, func(t ecs.Tag) bool {
			return t.TagKey == key && t.TagValue == value
		}) {
			return false
		}
	}
	return true
}

// addresses returns the private addresses of an instance, then its public
// ones.
func addresses(i ecs.Instance) []string {
	found := slices.Concat(i.VpcAttributes.PrivateIpAddress.IpAddress, i.InnerIpAddress.IpAddress,
		[]string{i.EipAddress.IpAddress}, i.PublicIpAddress.IpAddress)
	for _, n := range i.NetworkInterfaces.NetworkInterface {
		for _, a := range n.Ipv6Sets.Ipv6Set {
			found = append(found, a.Ipv6Address)
		}
	}
	var out []string
	for _, a := range found {
		if a != "" && !slices.Contains(out, a) {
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
	found, err := instances(api, s.region)
	if err != nil {
		return nil, err
	}

	res := &plgpb.ListHostsResponse{}
	for _, i := range found {
		if i.InstanceId == "" || i.Status != statusRunning {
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
			ExternalId:   i.InstanceId,
			ExternalName: i.InstanceName,
			Description:  "Alibaba Cloud ECS instance, type " + i.InstanceType,
			IpAddresses:  ips,
			SetIds:       setIds,
		})
	}
	return res, nil
}
