// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kubecatalog

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/hostcatalogs"
	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/hostsets"
	plgpb "github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/paktek123/hadd/internal/host/kubediscovery"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

func testCA(t *testing.T) string {
	t.Helper()
	s := httptest.NewTLSServer(nil)
	t.Cleanup(s.Close)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
}

func st(t *testing.T, m map[string]any) *structpb.Struct {
	t.Helper()
	if m == nil {
		return nil
	}
	s, err := structpb.NewStruct(m)
	require.NoError(t, err)
	return s
}

func catalog(t *testing.T, attrs, secrets map[string]any) *hostcatalogs.HostCatalog {
	t.Helper()
	c := &hostcatalogs.HostCatalog{Attrs: &hostcatalogs.HostCatalog_Attributes{Attributes: st(t, attrs)}}
	if secrets != nil {
		c.Secrets = st(t, secrets)
	}
	return c
}

func set(t *testing.T, id string, attrs map[string]any) *hostsets.HostSet {
	t.Helper()
	return &hostsets.HostSet{Id: id, Attrs: &hostsets.HostSet_Attributes{Attributes: st(t, attrs)}}
}

func TestCatalogValidation(t *testing.T) {
	ctx := context.Background()
	ca := testCA(t)
	attrs := func(extra map[string]any) map[string]any {
		m := map[string]any{"api_server": "https://k8s.example.com:6443", "ca_certificate": ca}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	token := map[string]any{"token": "tkn\n"}
	p := New(nil)

	res, err := p.OnCreateCatalog(ctx, &plgpb.OnCreateCatalogRequest{Catalog: catalog(t, attrs(nil), token)})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"token": "tkn"}, res.GetPersisted().GetSecrets().AsMap())

	for name, tc := range map[string]struct{ attrs, secrets map[string]any }{
		"no token":          {attrs(nil), nil},
		"token with spaces": {attrs(nil), map[string]any{"token": "a b"}},
		"unknown secret":    {attrs(nil), map[string]any{"token": "a", "password": "b"}},
		"unknown attribute": {attrs(map[string]any{"insecure": "true"}), token},
		"http":              {map[string]any{"api_server": "http://k8s.example.com", "ca_certificate": ca}, token},
		"no CA":             {map[string]any{"api_server": "https://k8s.example.com"}, token},
		"bad CA":            {attrs(map[string]any{"ca_certificate": "nope"}), token},
		"allowed_cidrs":     {attrs(map[string]any{"allowed_cidrs": "10.0.0.0/16"}), token},
		"empty CIDR list":   {attrs(map[string]any{"allowed_cidrs": []any{}}), token},
	} {
		_, err := p.OnCreateCatalog(ctx, &plgpb.OnCreateCatalogRequest{Catalog: catalog(t, tc.attrs, tc.secrets)})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), name)
	}
}

func TestParseAllowedCIDRs(t *testing.T) {
	got, err := ParseAllowedCIDRs([]string{"10.1.2.3/16", "172.16.0.0/12", "192.168.1.10/32", "fd12::/64"})
	require.NoError(t, err)
	assert.Equal(t, "10.1.0.0/16", got[0].String())
	assert.Len(t, got, 4)

	got, err = ParseAllowedCIDRs(nil)
	require.NoError(t, err)
	assert.Empty(t, got)

	for _, v := range []string{
		"127.0.0.0/8", "127.0.0.1/32", "::1/128", "169.254.169.254/32", "169.254.0.0/16", "fe80::/10",
		"0.0.0.0/0", "::/0", "10.0.0.0/7", "100.100.100.200/32", "fd00:ec2::254/128", "fd20:ce::254/128",
		"fc00::/7", "fd00:c1::a9fe:a9fe/128", "::ffff:10.0.0.0/104", "8.8.8.8/32", "10.0.0.1", "",
	} {
		_, err := ParseAllowedCIDRs([]string{"10.0.0.0/8", v})
		assert.Error(t, err, v)
	}
}

func TestListHostsHasADeadline(t *testing.T) {
	var deadlines []time.Time
	p := &Plugin{list: func(ctx context.Context, _ kubediscovery.Config) ([]kubediscovery.Host, error) {
		d, ok := ctx.Deadline()
		require.True(t, ok)
		deadlines = append(deadlines, d)
		return nil, nil
	}}
	_, err := p.ListHosts(context.Background(), &plgpb.ListHostsRequest{
		Catalog:   catalog(t, map[string]any{"api_server": "https://a.example.com", "ca_certificate": testCA(t)}, nil),
		Persisted: &plgpb.HostCatalogPersisted{Secrets: st(t, map[string]any{"token": "tkn"})},
		Sets: []*hostsets.HostSet{
			set(t, "s1", map[string]any{"label_selector": "app=a"}),
			set(t, "s2", map[string]any{"label_selector": "app=b"}),
		},
	})
	require.NoError(t, err)
	// One deadline covers every listing of the call.
	require.Len(t, deadlines, 2)
	assert.Equal(t, deadlines[0], deadlines[1])
	assert.LessOrEqual(t, time.Until(deadlines[0]), listTimeout)
}

// The operator's ranges reach every listing, and a private server is refused at
// connect time without them.
func TestAllowedRangesAreTheOperators(t *testing.T) {
	ctx := context.Background()
	allow, err := ParseAllowedCIDRs([]string{"10.1.0.0/16"})
	require.NoError(t, err)
	req := &plgpb.ListHostsRequest{
		Catalog:   catalog(t, map[string]any{"api_server": "https://10.255.255.1:6443", "ca_certificate": testCA(t)}, nil),
		Persisted: &plgpb.HostCatalogPersisted{Secrets: st(t, map[string]any{"token": "tkn"})},
		Sets:      []*hostsets.HostSet{set(t, "s1", map[string]any{"label_selector": "app=web"})},
	}
	var got []netip.Prefix
	p := New(allow)
	p.list = func(_ context.Context, c kubediscovery.Config) ([]kubediscovery.Host, error) {
		got = c.AllowCIDRs
		return nil, nil
	}
	_, err = p.ListHosts(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, allow, got)

	start := time.Now()
	_, err = New(nil).ListHosts(ctx, req)
	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.Less(t, time.Since(start), 5*time.Second, "refused without waiting for a connection")
}

func TestUpdateKeepsTokenOnlyForTheSameServer(t *testing.T) {
	ctx := context.Background()
	ca := testCA(t)
	current := map[string]any{"api_server": "https://a.example.com", "ca_certificate": ca}
	update := func(attrs, secrets map[string]any) (*plgpb.OnUpdateCatalogResponse, error) {
		return New(nil).OnUpdateCatalog(ctx, &plgpb.OnUpdateCatalogRequest{
			CurrentCatalog: catalog(t, current, nil),
			NewCatalog:     catalog(t, attrs, secrets),
			Persisted:      &plgpb.HostCatalogPersisted{Secrets: st(t, map[string]any{"token": "old"})},
		})
	}

	res, err := update(current, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"token": "old"}, res.GetPersisted().GetSecrets().AsMap())

	moved := map[string]any{"api_server": "https://b.example.com", "ca_certificate": ca}
	_, err = update(moved, nil)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = update(map[string]any{"api_server": "https://a.example.com", "ca_certificate": testCA(t) + "\n"}, nil)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = update(current, map[string]any{})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	res, err = update(moved, map[string]any{"token": "new"})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"token": "new"}, res.GetPersisted().GetSecrets().AsMap())
}

func TestSetValidation(t *testing.T) {
	ctx := context.Background()
	create := func(attrs map[string]any) error {
		_, err := New(nil).OnCreateSet(ctx, &plgpb.OnCreateSetRequest{Set: set(t, "hsplg_1", attrs)})
		return err
	}
	assert.NoError(t, create(map[string]any{"label_selector": "app=web"}))
	assert.NoError(t, create(map[string]any{"label_selector": "app=web", "resource": "pods", "namespace": "prod"}))
	for name, attrs := range map[string]map[string]any{
		"no selector":    {"resource": "pods"},
		"blank selector": {"label_selector": "  "},
		"bad resource":   {"label_selector": "a=b", "resource": "secrets"},
		"bad namespace":  {"label_selector": "a=b", "namespace": "../secrets"},
		"unknown":        {"label_selector": "a=b", "field_selector": "c=d"},
		"not a string":   {"label_selector": true},
	} {
		assert.Equal(t, codes.InvalidArgument, status.Code(create(attrs)), name)
	}
}

func TestListHosts(t *testing.T) {
	ctx := context.Background()
	var calls []kubediscovery.Config
	p := &Plugin{list: func(_ context.Context, c kubediscovery.Config) ([]kubediscovery.Host, error) {
		calls = append(calls, c)
		return []kubediscovery.Host{{ID: "prod/web", IPAddresses: []string{"10.0.0.1"}}}, nil
	}}
	req := &plgpb.ListHostsRequest{
		Catalog:   catalog(t, map[string]any{"api_server": "https://a.example.com", "ca_certificate": testCA(t)}, nil),
		Persisted: &plgpb.HostCatalogPersisted{Secrets: st(t, map[string]any{"token": "tkn"})},
		Sets: []*hostsets.HostSet{
			set(t, "s1", map[string]any{"label_selector": "app=web"}),
			set(t, "s2", map[string]any{"label_selector": "app=web"}),
			set(t, "s3", map[string]any{"label_selector": "app=web", "resource": "pods"}),
		},
	}
	res, err := p.ListHosts(ctx, req)
	require.NoError(t, err)
	require.Len(t, calls, 2)
	assert.Equal(t, "tkn", calls[0].Token)
	require.Len(t, res.GetHosts(), 2)
	assert.Equal(t, "services/prod/web", res.GetHosts()[0].GetExternalId())
	assert.Equal(t, []string{"s1", "s2"}, res.GetHosts()[0].GetSetIds())
	assert.Equal(t, "pods/prod/web", res.GetHosts()[1].GetExternalId())
	assert.Equal(t, []string{"s3"}, res.GetHosts()[1].GetSetIds())
	assert.Equal(t, []string{"10.0.0.1"}, res.GetHosts()[1].GetIpAddresses())

	// One failed listing fails the call.
	p.list = func(_ context.Context, c kubediscovery.Config) ([]kubediscovery.Host, error) {
		if c.Resource == kubediscovery.Pods {
			return nil, errors.New("boom")
		}
		return nil, nil
	}
	res, err = p.ListHosts(ctx, req)
	assert.Nil(t, res)
	assert.Equal(t, codes.Unavailable, status.Code(err))
}
