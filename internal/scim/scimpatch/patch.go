// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package scimpatch parses SCIM PATCH requests (RFC 7644 section 3.5.2) for
// users: the operations an identity provider uses to rename or deactivate an
// account. Anything it does not understand refuses the whole request. No SCIM
// endpoint exists yet.
package scimpatch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

const (
	// Schema is the message schema of a PATCH request.
	Schema        = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	maxBodyLength = 64 * 1024
	maxOperations = 32
	maxValue      = 512
)

// ErrInvalid is returned for a request that must be refused as a whole.
var ErrInvalid = errors.New("scimpatch: invalid or unsupported patch request")

// ErrNoTarget is returned for a remove without a path (RFC 7644 3.5.2.2). It
// is also an ErrInvalid.
var ErrNoTarget = fmt.Errorf("%w: remove needs a path", ErrInvalid)

// attributeName takes the URN of the core User schema off a name.
func attributeName(name string) string {
	const prefix = "urn:ietf:params:scim:schemas:core:2.0:User:"
	if len(name) > len(prefix) && strings.EqualFold(name[:len(prefix)], prefix) {
		return name[len(prefix):]
	}
	return name
}

// UserChanges are the attributes to change. A nil field is left as it is.
type UserChanges struct {
	Active      *bool
	UserName    *string
	DisplayName *string
	ExternalId  *string
}

type request struct {
	Schemas    []string `json:"schemas"`
	Operations []struct {
		Op    string          `json:"op"`
		Path  string          `json:"path"`
		Value json.RawMessage `json:"value"`
	} `json:"Operations"`
}

// ParseUser parses body. Operations are applied in order, so a later one wins.
// Only add and replace are supported; removing an attribute is refused.
func ParseUser(body []byte) (UserChanges, error) {
	var out UserChanges
	if len(body) > maxBodyLength {
		return UserChanges{}, ErrInvalid
	}
	var r request
	d := json.NewDecoder(bytes.NewReader(body))
	if err := d.Decode(&r); err != nil {
		return UserChanges{}, ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return UserChanges{}, ErrInvalid
	}
	if !slices.Contains(r.Schemas, Schema) || len(r.Operations) == 0 || len(r.Operations) > maxOperations {
		return UserChanges{}, ErrInvalid
	}
	for _, op := range r.Operations {
		if strings.EqualFold(op.Op, "remove") && op.Path == "" {
			return UserChanges{}, ErrNoTarget
		}
		if !strings.EqualFold(op.Op, "replace") && !strings.EqualFold(op.Op, "add") {
			return UserChanges{}, ErrInvalid
		}
		if op.Path != "" {
			if !out.set(op.Path, op.Value) {
				return UserChanges{}, ErrInvalid
			}
			continue
		}
		var attrs map[string]json.RawMessage
		if err := json.Unmarshal(op.Value, &attrs); err != nil || len(attrs) == 0 {
			return UserChanges{}, ErrInvalid
		}
		for k, v := range attrs {
			// Two spellings of one attribute would apply in map order.
			for other := range attrs {
				if other != k && strings.EqualFold(attributeName(other), attributeName(k)) {
					return UserChanges{}, ErrInvalid
				}
			}
			if !out.set(k, v) {
				return UserChanges{}, ErrInvalid
			}
		}
	}
	return out, nil
}

func (c *UserChanges) set(path string, raw json.RawMessage) bool {
	path = attributeName(path)
	if strings.EqualFold(path, "active") {
		b, ok := boolean(raw)
		if !ok {
			return false
		}
		c.Active = &b
		return true
	}
	var s *string
	if err := json.Unmarshal(raw, &s); err != nil || s == nil || *s == "" || len(*s) > maxValue {
		return false
	}
	switch {
	case strings.EqualFold(path, "userName"):
		c.UserName = s
	case strings.EqualFold(path, "displayName"):
		c.DisplayName = s
	case strings.EqualFold(path, "externalId"):
		c.ExternalId = s
	default:
		return false
	}
	return true
}

// boolean accepts a JSON boolean, or the strings "True" and "False" that some
// identity providers send.
func boolean(raw json.RawMessage) (bool, bool) {
	s := string(raw)
	if u, err := strconv.Unquote(s); err == nil {
		s = strings.ToLower(u)
	}
	switch s {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

// Deactivates reports whether a PATCH body asks to set active to false,
// whatever else it holds. It is for a request ParseUser refuses: nothing in
// such a request may hold up removing access.
func Deactivates(body []byte) bool {
	var r request
	// An operation of the wrong type does not hide the others.
	var typeErr *json.UnmarshalTypeError
	if err := json.Unmarshal(body, &r); err != nil && !errors.As(err, &typeErr) {
		return false
	}
	for _, op := range r.Operations {
		if !strings.EqualFold(op.Op, "replace") && !strings.EqualFold(op.Op, "add") {
			continue
		}
		if strings.EqualFold(attributeName(op.Path), "active") && isFalse(op.Value) {
			return true
		}
		if op.Path == "" && ResourceDeactivates(op.Value) {
			return true
		}
	}
	return false
}

// ResourceDeactivates is Deactivates for a User resource, as PUT sends.
func ResourceDeactivates(body []byte) bool {
	var attrs map[string]json.RawMessage
	if err := json.Unmarshal(body, &attrs); err != nil {
		return false
	}
	for k, v := range attrs {
		if strings.EqualFold(attributeName(k), "active") && isFalse(v) {
			return true
		}
	}
	return false
}

func isFalse(raw json.RawMessage) bool {
	b, ok := boolean(raw)
	return ok && !b
}
