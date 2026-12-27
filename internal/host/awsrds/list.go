// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package awsrds

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	errListing = status.Error(codes.Unavailable, "cannot list the RDS resources")
	errTooMany = status.Error(codes.ResourceExhausted, "too many RDS resources to list")
)

func instances(ctx context.Context, api API) ([]resource, error) {
	var out []resource
	pages := rds.NewDescribeDBInstancesPaginator(api, &rds.DescribeDBInstancesInput{})
	for seen := 0; pages.HasMorePages(); {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, errListing
		}
		if seen += max(len(page.DBInstances), 1); seen > maxResources {
			return nil, errTooMany
		}
		for _, d := range page.DBInstances {
			// An instance being created has no endpoint yet.
			if d.Endpoint == nil {
				continue
			}
			out = append(out, resource{
				kind: typeInstance, arn: aws.ToString(d.DBInstanceArn), name: aws.ToString(d.DBInstanceIdentifier),
				engine: aws.ToString(d.Engine), address: aws.ToString(d.Endpoint.Address),
				port: aws.ToInt32(d.Endpoint.Port), tags: d.TagList,
			})
		}
	}
	return out, nil
}

// clusters lists each cluster with its writer endpoint.
func clusters(ctx context.Context, api API) ([]resource, error) {
	var out []resource
	pages := rds.NewDescribeDBClustersPaginator(api, &rds.DescribeDBClustersInput{})
	for seen := 0; pages.HasMorePages(); {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, errListing
		}
		if seen += max(len(page.DBClusters), 1); seen > maxResources {
			return nil, errTooMany
		}
		for _, d := range page.DBClusters {
			out = append(out, resource{
				kind: typeCluster, arn: aws.ToString(d.DBClusterArn), name: aws.ToString(d.DBClusterIdentifier),
				engine: aws.ToString(d.Engine), address: aws.ToString(d.Endpoint),
				port: aws.ToInt32(d.Port), tags: d.TagList,
			})
		}
	}
	return out, nil
}

// ListHosts returns the resources that match at least one set.
func (p *Plugin) ListHosts(ctx context.Context, req *plgpb.ListHostsRequest) (*plgpb.ListHostsResponse, error) {
	s, err := parseSettings(req.GetCatalog().GetScopeId(), req.GetCatalog().GetAttributes(), req.GetPersisted().GetSecrets())
	if err != nil {
		return nil, err
	}
	filters := make([]filter, len(req.GetSets()))
	wanted := map[string]bool{}
	for i, set := range req.GetSets() {
		if filters[i], err = parseFilter(set.GetAttributes()); err != nil {
			return nil, err
		}
		for _, t := range filters[i].types {
			wanted[t] = true
		}
	}
	if len(wanted) == 0 {
		return &plgpb.ListHostsResponse{}, nil
	}
	api, err := p.client(ctx, s)
	if err != nil {
		return nil, err
	}
	var found []resource
	for _, list := range []struct {
		kind string
		fn   func(context.Context, API) ([]resource, error)
	}{{typeInstance, instances}, {typeCluster, clusters}} {
		if !wanted[list.kind] {
			continue
		}
		got, err := list.fn(ctx, api)
		if err != nil {
			return nil, err
		}
		found = append(found, got...)
	}

	res := &plgpb.ListHostsResponse{}
	for _, r := range found {
		if r.arn == "" || r.address == "" {
			continue
		}
		var setIds []string
		for i, set := range req.GetSets() {
			if filters[i].match(r) {
				setIds = append(setIds, set.GetId())
			}
		}
		if len(setIds) == 0 {
			continue
		}
		res.Hosts = append(res.Hosts, &plgpb.ListHostsResponseHost{
			ExternalId:   r.arn,
			ExternalName: r.name,
			Description:  fmt.Sprintf("RDS %s, engine %s, port %d", r.kind, r.engine, r.port),
			DnsNames:     []string{r.address},
			SetIds:       setIds,
		})
	}
	return res, nil
}
