// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package kubecatalog is a dynamic host catalog plugin that lists the Services
// or Pods of a Kubernetes cluster through package kubediscovery. It only sends
// GET requests to the list endpoints of the core API.
//
// The token of a service account is the only secret. It is stored encrypted
// with the other host catalog secrets, and it has to be given again when the
// API server or its CA changes, so that a stored token is never sent to a
// destination it was not entered for.
//
// Private API server addresses are refused unless the operator names their
// range in the controller configuration. A catalog cannot open a range, and the
// address is checked each time a connection is made.
//
// It fails closed: unknown attributes are refused and a listing that cannot be
// completed returns an error rather than a partial list. Errors never carry the
// token or text sent by the API server.
package kubecatalog

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/paktek123/hadd/internal/host/kubediscovery"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	attrApiServer = "api_server"
	attrCA        = "ca_certificate"
	// attrAllowedCIDRs is refused: only the operator opens private ranges.
	attrAllowedCIDRs = "allowed_cidrs"

	attrResource  = "resource"
	attrNamespace = "namespace"
	attrSelector  = "label_selector"

	secretToken = "token"
)

var (
	// privatePrefixes are the only ranges an operator may open. Loopback,
	// link-local and the other special ranges stay blocked.
	privatePrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
	}
	// metadataPrefixes are cloud metadata addresses inside fc00::/7.
	metadataPrefixes = []netip.Prefix{
		netip.MustParsePrefix("fd00:ec2::/32"),
		netip.MustParsePrefix("fd20:ce::/32"),
		netip.MustParsePrefix("fd00:c1::/32"),
	}

	errListing = status.Error(codes.Unavailable, "cannot list the Kubernetes resources")
)

// listTimeout bounds all the listings of one ListHosts call. Catalogs are synced
// one at a time, so a slow API server would otherwise hold up every project.
const listTimeout = time.Minute

// Plugin implements the host plugin service.
type Plugin struct {
	plgpb.UnimplementedHostPluginServiceServer

	// allow holds the private ranges the operator opened.
	allow []netip.Prefix
	list  func(context.Context, kubediscovery.Config) ([]kubediscovery.Host, error)
}

// New returns the plugin. allow holds the private ranges the operator lets
// catalogs reach, as read by ParseAllowedCIDRs.
func New(allow []netip.Prefix) *Plugin {
	return &Plugin{allow: slices.Clone(allow), list: kubediscovery.List}
}

var _ plgpb.HostPluginServiceServer = (*Plugin)(nil)

func invalid(msg string) error { return status.Error(codes.InvalidArgument, msg) }

// stringValue returns the string of a value that has to be a non-empty string.
func stringValue(v *structpb.Value, name string) (string, error) {
	s, ok := v.GetKind().(*structpb.Value_StringValue)
	if !ok || strings.TrimSpace(s.StringValue) == "" {
		return "", invalid(name + " must be a non-empty string")
	}
	return s.StringValue, nil
}

// ParseAllowedCIDRs reads the private ranges the operator lets catalogs reach.
// Only prefixes inside the private ranges, without cloud metadata addresses, are
// accepted. An empty list opens nothing.
func ParseAllowedCIDRs(values []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, v := range values {
		p, err := netip.ParsePrefix(v)
		if err != nil || !private(p) {
			return nil, fmt.Errorf("%q is not a prefix inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or fc00::/7 without cloud metadata addresses", v)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func private(p netip.Prefix) bool {
	if slices.ContainsFunc(metadataPrefixes, p.Overlaps) {
		return false
	}
	return slices.ContainsFunc(privatePrefixes, func(q netip.Prefix) bool {
		return p.Bits() >= q.Bits() && q.Contains(p.Addr())
	})
}

// parseCatalog reads a catalog's attributes and secrets into the cluster part
// of a discovery configuration.
func parseCatalog(attrs, secrets *structpb.Struct) (kubediscovery.Config, error) {
	var c kubediscovery.Config
	for k, v := range attrs.GetFields() {
		var err error
		switch k {
		case attrApiServer:
			c.APIServer, err = stringValue(v, k)
		case attrCA:
			var ca string
			ca, err = stringValue(v, k)
			c.CA = []byte(ca)
		case attrAllowedCIDRs:
			return c, invalid("allowed_cidrs is not supported; the operator sets kubernetes_discovery_allowed_cidrs in the controller configuration")
		default:
			return c, invalid("unknown attribute")
		}
		if err != nil {
			return c, err
		}
	}
	for k, v := range secrets.GetFields() {
		if k != secretToken {
			return c, invalid("unknown secret")
		}
		token, err := stringValue(v, k)
		if err != nil {
			return c, err
		}
		// A token read from a file usually ends with a newline.
		c.Token = strings.TrimSpace(token)
	}
	// The resource and selector belong to a set, so placeholders stand in.
	check := c
	check.Resource, check.LabelSelector = kubediscovery.Services, "placeholder"
	if err := check.Validate(); err != nil {
		return c, invalid(err.Error())
	}
	return c, nil
}

func persisted(c kubediscovery.Config) (*plgpb.HostCatalogPersisted, error) {
	st, err := structpb.NewStruct(map[string]any{secretToken: c.Token})
	if err != nil {
		return nil, status.Error(codes.Internal, "cannot store the secrets")
	}
	return &plgpb.HostCatalogPersisted{Secrets: st}, nil
}

// OnCreateCatalog validates a new catalog and returns the secrets to store.
func (p *Plugin) OnCreateCatalog(_ context.Context, req *plgpb.OnCreateCatalogRequest) (*plgpb.OnCreateCatalogResponse, error) {
	c, err := parseCatalog(req.GetCatalog().GetAttributes(), req.GetCatalog().GetSecrets())
	if err != nil {
		return nil, err
	}
	per, err := persisted(c)
	if err != nil {
		return nil, err
	}
	return &plgpb.OnCreateCatalogResponse{Persisted: per}, nil
}

// OnUpdateCatalog validates an updated catalog. The stored token stays unless a
// new one is given, which is required when the API server or CA changes.
func (p *Plugin) OnUpdateCatalog(_ context.Context, req *plgpb.OnUpdateCatalogRequest) (*plgpb.OnUpdateCatalogResponse, error) {
	secrets := req.GetNewCatalog().GetSecrets()
	if secrets == nil {
		current, updated := req.GetCurrentCatalog().GetAttributes().GetFields(), req.GetNewCatalog().GetAttributes().GetFields()
		for _, name := range []string{attrApiServer, attrCA} {
			if current[name].GetStringValue() != updated[name].GetStringValue() {
				return nil, invalid("the token has to be given again when api_server or ca_certificate changes")
			}
		}
		secrets = req.GetPersisted().GetSecrets()
	}
	c, err := parseCatalog(req.GetNewCatalog().GetAttributes(), secrets)
	if err != nil {
		return nil, err
	}
	per, err := persisted(c)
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
	resource            kubediscovery.Resource
	namespace, selector string
}

func parseFilter(attrs *structpb.Struct) (filter, error) {
	f := filter{resource: kubediscovery.Services}
	for k, v := range attrs.GetFields() {
		s, err := stringValue(v, k)
		switch k {
		case attrResource:
			f.resource = kubediscovery.Resource(s)
		case attrNamespace:
			f.namespace = s
		case attrSelector:
			f.selector = s
		default:
			return f, invalid("unknown set attribute")
		}
		if err != nil {
			return f, err
		}
	}
	if err := f.check(); err != nil {
		return f, err
	}
	return f, nil
}

// check validates a set's values with a placeholder cluster.
func (f filter) check() error {
	c := f.config(kubediscovery.Config{APIServer: "https://placeholder", Token: "placeholder"})
	if err := c.ValidateRequest(); err != nil {
		return invalid(err.Error())
	}
	return nil
}

func (f filter) config(c kubediscovery.Config) kubediscovery.Config {
	c.Resource, c.Namespace, c.LabelSelector = f.resource, f.namespace, f.selector
	return c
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

// ListHosts returns the objects that match at least one set. Any failed
// listing fails the whole call, so that no host is removed because of it.
func (p *Plugin) ListHosts(ctx context.Context, req *plgpb.ListHostsRequest) (*plgpb.ListHostsResponse, error) {
	cluster, err := parseCatalog(req.GetCatalog().GetAttributes(), req.GetPersisted().GetSecrets())
	if err != nil {
		return nil, err
	}
	filters := make([]filter, len(req.GetSets()))
	for i, set := range req.GetSets() {
		if filters[i], err = parseFilter(set.GetAttributes()); err != nil {
			return nil, err
		}
	}

	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()

	listed := map[filter][]kubediscovery.Host{}
	byId := map[string]*plgpb.ListHostsResponseHost{}
	res := &plgpb.ListHostsResponse{}
	for i, set := range req.GetSets() {
		f := filters[i]
		hosts, ok := listed[f]
		if !ok {
			c := f.config(cluster)
			c.AllowCIDRs = p.allow
			if hosts, err = p.list(ctx, c); err != nil {
				return nil, errListing
			}
			listed[f] = hosts
		}
		for _, h := range hosts {
			// A Service and a Pod can share a namespace and name.
			id := string(f.resource) + "/" + h.ID
			host := byId[id]
			if host == nil {
				host = &plgpb.ListHostsResponseHost{
					ExternalId:   id,
					ExternalName: h.ID,
					Description:  "Kubernetes " + strings.TrimSuffix(string(f.resource), "s") + " " + h.ID,
					IpAddresses:  h.IPAddresses,
					DnsNames:     h.DNSNames,
				}
				byId[id] = host
				res.Hosts = append(res.Hosts, host)
			}
			host.SetIds = append(host.SetIds, set.GetId())
		}
	}
	return res, nil
}
