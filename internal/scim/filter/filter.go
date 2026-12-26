// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package filter parses the small part of SCIM filtering (RFC 7644 section
// 3.4.2.2) that identity providers use to look a user or group up. It is not
// wired into an endpoint.
package filter

import (
	"encoding/json"
	"errors"
	"strings"
)

// MaxLen is the longest filter accepted.
const MaxLen = 1024

// ErrUnsupported is returned for anything but `attribute eq "value"`. An
// endpoint must answer it with an error: ignoring a filter would return every
// resource.
var ErrUnsupported = errors.New("scim: unsupported filter")

// Equals is a filter that selects resources whose Attribute equals Value.
type Equals struct {
	// Attribute is "userName", "externalId" or "displayName".
	Attribute string
	Value     string
}

var attributes = []string{"userName", "externalId", "displayName"}

// Parse parses a filter. Attribute names and the operator ignore case, and the
// value is a JSON string.
func Parse(s string) (Equals, error) {
	if len(s) > MaxLen {
		return Equals{}, ErrUnsupported
	}
	attr, rest, ok := strings.Cut(strings.TrimSpace(s), " ")
	if !ok {
		return Equals{}, ErrUnsupported
	}
	op, val, ok := strings.Cut(strings.TrimSpace(rest), " ")
	if !ok || !strings.EqualFold(op, "eq") {
		return Equals{}, ErrUnsupported
	}
	val = strings.TrimSpace(val)
	var v string
	// Unmarshal refuses anything after the string, such as a second clause.
	if !strings.HasPrefix(val, `"`) || json.Unmarshal([]byte(val), &v) != nil {
		return Equals{}, ErrUnsupported
	}
	for _, a := range attributes {
		if strings.EqualFold(a, attr) {
			return Equals{Attribute: a, Value: v}, nil
		}
	}
	return Equals{}, ErrUnsupported
}
