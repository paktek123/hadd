// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package endpointlist restricts the storage endpoints the controller calls, and
// gives workers the key of, to the ones the operator lists in its
// configuration file.
package endpointlist

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"google.golang.org/protobuf/types/known/structpb"
)

// attribute is the storage bucket attribute that names a custom endpoint.
const attribute = "endpoint_url"

// ErrNotAllowed is returned instead of calling an endpoint that is not listed.
// It does not hold the address.
var ErrNotAllowed = errors.New("the endpoint_url is not in the controller's storage_bucket_allowed_endpoints")

// List holds the allowed origins. The zero value allows no custom endpoint.
type List struct {
	origins map[string]bool
}

// Parse reads the configured entries, each an http or https origin such as
// "https://s3.example.com:9000". The error names the entry by position only.
func Parse(entries []string) (List, error) {
	var l List
	for i, e := range entries {
		o, ok := origin(e)
		if !ok {
			return List{}, fmt.Errorf("entry %d must be http://host[:port] or https://host[:port], with no user, path, query or fragment", i+1)
		}
		if l.origins == nil {
			l.origins = map[string]bool{}
		}
		l.origins[o] = true
	}
	return l, nil
}

// origin returns the canonical scheme://host:port of an address.
func origin(s string) (string, bool) {
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.ForceQuery || strings.Contains(s, "#") {
		return "", false
	}
	port := u.Port()
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return "", false
	case port != "":
	case strings.HasSuffix(u.Host, ":"):
		return "", false
	case u.Scheme == "http":
		port = "80"
	default:
		port = "443"
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.Contains(host, "*") {
		return "", false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		host = a.String()
	}
	return u.Scheme + "://" + net.JoinHostPort(host, port), true
}

// Check refuses a bucket whose attributes name an endpoint that is not listed.
func (l List) Check(attrs *structpb.Struct) error {
	v, ok := attrs.GetFields()[attribute]
	if !ok {
		return nil
	}
	switch k := v.GetKind().(type) {
	case *structpb.Value_NullValue:
		return nil
	case *structpb.Value_StringValue:
		if o, ok := origin(k.StringValue); ok && l.origins[o] {
			return nil
		}
	}
	return ErrNotAllowed
}

// attributed is the bucket of a plugin request.
type attributed interface {
	GetAttributes() *structpb.Struct
}

// checkBucket fails closed when the request has no bucket.
func (l List) checkBucket(present bool, bucket attributed) error {
	if !present {
		return ErrNotAllowed
	}
	return l.Check(bucket.GetAttributes())
}
