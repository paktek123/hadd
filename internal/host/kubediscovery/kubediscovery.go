// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package kubediscovery lists the Services or Pods of a Kubernetes cluster that
// match a label selector and turns them into host addresses, for a host catalog
// that follows the cluster. Package kubecatalog is the plugin that calls it.
//
// It fails closed. The API server is reached only over HTTPS with the CA the
// caller supplies, through the netguard dialer, without redirects or proxies.
// Any error, truncated answer or exceeded limit gives no hosts at all, so a
// catalog is never synced from part of a cluster. Errors never contain the
// token or text sent by the server.
package kubediscovery

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/paktek123/hadd/internal/netguard"
)

// Resource is the kind of object to discover.
type Resource string

const (
	Services Resource = "services"
	Pods     Resource = "pods"
)

const (
	pageSize     = 250
	maxPageBytes = 8 << 20
	maxPages     = 40
	// maxObjects holds whatever page sizes the server chooses.
	maxObjects      = pageSize * maxPages
	maxSelectorSize = 1024
	requestTimeout  = 30 * time.Second
)

// ErrDiscovery is the error of every failed listing.
var ErrDiscovery = errors.New("kubernetes discovery failed")

var errTooManyObjects = errors.New("too many objects")

var labelName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Config names the cluster and what to list in it.
type Config struct {
	// APIServer is the https URL of the API server, without user info, query
	// or fragment.
	APIServer string
	// CA is the PEM bundle that signed the API server certificate. It is
	// required; the system roots are not used.
	CA []byte
	// Token is the bearer token of a service account that may list the
	// resource.
	Token string
	// Resource is Services or Pods.
	Resource Resource
	// Namespace limits the listing. Empty lists every namespace.
	Namespace string
	// LabelSelector is passed to the API server. It is required, so that a
	// catalog never takes in a whole cluster by omission.
	LabelSelector string
	// AllowCIDRs are the destinations netguard would otherwise block, such as
	// the private range of the API server.
	AllowCIDRs []netip.Prefix
}

// Host is one discovered object.
type Host struct {
	// ID is "<namespace>/<name>".
	ID          string
	Namespace   string
	Name        string
	IPAddresses []string
	DNSNames    []string
}

func failf(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrDiscovery}, args...)...)
}

// ValidateRequest checks everything but the CA, without reaching the server.
func (c Config) ValidateRequest() error {
	_, err := c.listURL()
	return err
}

// Validate checks a configuration without reaching the server.
func (c Config) Validate() error {
	if _, err := c.listURL(); err != nil {
		return err
	}
	_, err := c.roots()
	return err
}

func (c Config) roots() (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(c.CA) {
		return nil, failf("a PEM encoded CA certificate is required")
	}
	return roots, nil
}

func (c Config) listURL() (*url.URL, error) {
	u, err := url.Parse(c.APIServer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, failf("the API server must be an https URL without user info, query or fragment")
	}
	switch {
	case c.Token == "" || strings.ContainsAny(c.Token, " \t\r\n\x00"):
		return nil, failf("a bearer token without white space is required")
	case c.Resource != Services && c.Resource != Pods:
		return nil, failf("the resource must be %q or %q", Services, Pods)
	case c.Namespace != "" && !labelName.MatchString(c.Namespace):
		return nil, failf("invalid namespace")
	case strings.TrimSpace(c.LabelSelector) == "" || len(c.LabelSelector) > maxSelectorSize:
		return nil, failf("a label selector of at most %d bytes is required", maxSelectorSize)
	}
	path := []string{"api", "v1"}
	if c.Namespace != "" {
		path = append(path, "namespaces", c.Namespace)
	}
	u = u.JoinPath(append(path, string(c.Resource))...)
	return u, nil
}

// List returns the hosts that match, ordered by ID. Objects without a usable
// address are left out.
func List(ctx context.Context, cfg Config) ([]Host, error) {
	u, err := cfg.listURL()
	if err != nil {
		return nil, err
	}
	roots, err := cfg.roots()
	if err != nil {
		return nil, err
	}
	dialer := &netguard.Dialer{Resolver: net.DefaultResolver, Allow: cfg.AllowCIDRs, Timeout: requestTimeout}
	transport := &http.Transport{
		Proxy:           nil,
		DialContext:     dialer.DialContext,
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var hosts []Host
	next := ""
	seen := 0
	for range maxPages {
		q := url.Values{"labelSelector": {cfg.LabelSelector}, "limit": {strconv.Itoa(pageSize)}}
		if next != "" {
			q.Set("continue", next)
		}
		u.RawQuery = q.Encode()
		page, err := fetch(ctx, client, u.String(), cfg.Token)
		if err != nil {
			return nil, err
		}
		if seen += len(page.Items); seen > maxObjects {
			return nil, failf("more than %d objects", maxObjects)
		}
		for _, item := range page.Items {
			h, ok, err := toHost(cfg.Resource, item)
			if err != nil {
				return nil, err
			}
			if ok {
				hosts = append(hosts, h)
			}
		}
		if next = page.Metadata.Continue; next == "" {
			slices.SortFunc(hosts, func(a, b Host) int { return strings.Compare(a.ID, b.ID) })
			return hosts, nil
		}
	}
	return nil, failf("more than %d pages of results", maxPages)
}

type list struct {
	Kind     string `json:"kind"`
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items objects `json:"items"`
}

// objects stops decoding at the object limit, so that a page of very many
// small items is not held in memory.
type objects []object

func (o *objects) UnmarshalJSON(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	switch t, err := d.Token(); {
	case err != nil:
		return err
	case t == nil:
		return nil
	case t != json.Delim('['):
		return errors.New("items is not an array")
	}
	for d.More() {
		if len(*o) >= maxObjects {
			return errTooManyObjects
		}
		var item object
		if err := d.Decode(&item); err != nil {
			return err
		}
		*o = append(*o, item)
	}
	return nil
}

func fetch(ctx context.Context, client *http.Client, target, token string) (*list, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, failf("cannot build the request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrDiscovery, ctxErr)
		}
		return nil, failf("cannot reach the API server")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, failf("the API server answered with status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPageBytes+1))
	switch {
	case err != nil:
		return nil, failf("cannot read the answer")
	case len(body) > maxPageBytes:
		return nil, failf("the answer is larger than %d bytes", maxPageBytes)
	}
	var page list
	err = json.Unmarshal(body, &page)
	if errors.Is(err, errTooManyObjects) {
		return nil, failf("more than %d objects", maxObjects)
	}
	if err != nil || !strings.HasSuffix(page.Kind, "List") {
		return nil, failf("the answer is not a Kubernetes list")
	}
	return &page, nil
}
