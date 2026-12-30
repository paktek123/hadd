// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package scimfilter parses the one SCIM filter form that provisioning clients
// need to find a resource: `attribute eq "value"` (RFC 7644 section 3.4.2.2).
// Everything else is refused. No SCIM endpoint exists yet.
package scimfilter

import (
	"encoding/json"
	"errors"
	"strings"
)

// maxFilterLength bounds the filter string.
const maxFilterLength = 1024

// ErrUnsupported is returned for a filter that is malformed or not supported.
// A server must answer it with an invalidFilter error, never with an
// unfiltered list.
var ErrUnsupported = errors.New("scimfilter: unsupported filter")

// Filter is an equality test on one attribute.
type Filter struct {
	Attribute string // canonical name from the allowed list
	Value     string
}

// Parse parses filter. allowed holds the attribute names the resource can be
// searched by; names and the eq operator are case insensitive.
func Parse(filter string, allowed ...string) (Filter, error) {
	if len(filter) > maxFilterLength {
		return Filter{}, ErrUnsupported
	}
	attr, rest, ok := strings.Cut(strings.TrimSpace(filter), " ")
	if !ok {
		return Filter{}, ErrUnsupported
	}
	op, lit, ok := strings.Cut(strings.TrimLeft(rest, " "), " ")
	if !ok || !strings.EqualFold(op, "eq") {
		return Filter{}, ErrUnsupported
	}
	lit = strings.TrimLeft(lit, " ")
	if len(lit) < 2 || lit[0] != '"' {
		return Filter{}, ErrUnsupported
	}
	// A JSON string decode refuses anything after the closing quote, so a
	// compound expression cannot slip through as part of the value.
	var value string
	if err := json.Unmarshal([]byte(lit), &value); err != nil {
		return Filter{}, ErrUnsupported
	}
	for _, a := range allowed {
		// The name may carry the URN of its core schema (RFC 7644 3.10).
		if strings.EqualFold(a, attr) || strings.EqualFold("urn:ietf:params:scim:schemas:core:2.0:User:"+a, attr) && (a == "userName" || a == "externalId") ||
			strings.EqualFold("urn:ietf:params:scim:schemas:core:2.0:Group:"+a, attr) && (a == "displayName" || a == "externalId") {
			return Filter{Attribute: a, Value: value}, nil
		}
	}
	return Filter{}, ErrUnsupported
}
