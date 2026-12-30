// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package scimgrouppatch parses SCIM PATCH requests (RFC 7644 section 3.5.2)
// that change group membership or rename a group. Anything it does not
// understand refuses the whole request, so a membership removal is never
// silently dropped. No SCIM endpoint exists yet.
package scimgrouppatch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

const (
	// Schema is the message schema of a PATCH request.
	Schema        = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	maxBodyLength = 1 << 20
	maxOperations = 100
	maxMembers    = 10_000
	maxValue      = 512
)

// ErrInvalid is returned for a request that must be refused as a whole.
var ErrInvalid = errors.New("scimgrouppatch: invalid or unsupported patch request")

// ErrNoTarget is returned for a remove without a path (RFC 7644 3.5.2.2). It
// is also an ErrInvalid.
var ErrNoTarget = fmt.Errorf("%w: remove needs a path", ErrInvalid)

const attributePrefix = "urn:ietf:params:scim:schemas:core:2.0:Group:"

// attributePath takes the URN of the core Group schema off a path.
func attributePath(path string) string {
	if len(path) > len(attributePrefix) && strings.EqualFold(path[:len(attributePrefix)], attributePrefix) {
		return path[len(attributePrefix):]
	}
	return path
}

// Kind says what a Change does.
type Kind int

const (
	AddMembers Kind = iota + 1
	RemoveMembers
	ReplaceMembers // an empty list empties the group
	Rename
	SetExternalId
)

// Change is one operation. Changes must be applied in order.
type Change struct {
	Kind       Kind
	MemberIds  []string
	Name       string
	ExternalId string
}

type member struct {
	Value string `json:"value"`
}

// Parse parses body.
func Parse(body []byte) ([]Change, error) {
	if len(body) > maxBodyLength {
		return nil, ErrInvalid
	}
	var r struct {
		Schemas    []string `json:"schemas"`
		Operations []struct {
			Op    string          `json:"op"`
			Path  string          `json:"path"`
			Value json.RawMessage `json:"value"`
		} `json:"Operations"`
	}
	d := json.NewDecoder(bytes.NewReader(body))
	if err := d.Decode(&r); err != nil {
		return nil, ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrInvalid
	}
	if !slices.Contains(r.Schemas, Schema) || len(r.Operations) == 0 || len(r.Operations) > maxOperations {
		return nil, ErrInvalid
	}
	var out []Change
	for _, op := range r.Operations {
		verb := strings.ToLower(op.Op)
		if verb == "remove" && op.Path == "" {
			return nil, ErrNoTarget
		}
		if op.Path == "" {
			changes, ok := attributes(verb, op.Value)
			if !ok {
				return nil, ErrInvalid
			}
			out = append(out, changes...)
			continue
		}
		c, ok := change(verb, attributePath(op.Path), op.Value)
		if !ok {
			return nil, ErrInvalid
		}
		out = append(out, c)
	}
	return out, nil
}

// change reads one operation that has a path.
func change(verb, path string, value json.RawMessage) (Change, bool) {
	set := verb == "add" || verb == "replace"
	switch {
	case strings.EqualFold(path, "members") && set:
		ids, ok := members(value)
		if !ok {
			return Change{}, false
		}
		if verb == "replace" {
			return Change{Kind: ReplaceMembers, MemberIds: ids}, true
		}
		return Change{Kind: AddMembers, MemberIds: ids}, true
	case verb == "remove" && strings.EqualFold(path, "members"):
		// Without a value this means every member (RFC 7644 3.5.2.2); a
		// value lists the members to remove, as some providers send it.
		if len(value) == 0 {
			return Change{Kind: ReplaceMembers}, true
		}
		ids, ok := members(value)
		if !ok || len(ids) == 0 {
			return Change{}, false
		}
		return Change{Kind: RemoveMembers, MemberIds: ids}, true
	case verb == "remove" && len(value) == 0:
		id, ok := filteredMember(path)
		if !ok {
			return Change{}, false
		}
		return Change{Kind: RemoveMembers, MemberIds: []string{id}}, true
	case set && (strings.EqualFold(path, "displayName") || strings.EqualFold(path, "externalId")):
		var s string
		if err := json.Unmarshal(value, &s); err != nil || strings.TrimSpace(s) == "" || len(s) > maxValue {
			return Change{}, false
		}
		if strings.EqualFold(path, "displayName") {
			return Change{Kind: Rename, Name: s}, true
		}
		return Change{Kind: SetExternalId, ExternalId: s}, true
	}
	return Change{}, false
}

// attributes reads an add or replace without a path: its value holds the
// attributes. The id, which some providers repeat, is read only and ignored.
func attributes(verb string, value json.RawMessage) ([]Change, bool) {
	var attrs map[string]json.RawMessage
	if (verb != "add" && verb != "replace") || json.Unmarshal(value, &attrs) != nil {
		return nil, false
	}
	named := map[string]json.RawMessage{}
	for k, v := range attrs {
		name := strings.ToLower(attributePath(k))
		if _, twice := named[name]; twice {
			return nil, false
		}
		named[name] = v
	}
	delete(named, "id")
	var out []Change
	// A fixed order: the result must not depend on map iteration.
	for _, name := range []string{"displayname", "externalid", "members"} {
		v, ok := named[name]
		if !ok {
			continue
		}
		delete(named, name)
		c, ok := change(verb, name, v)
		// Adding no members says nothing.
		if !ok || (c.Kind == AddMembers && len(c.MemberIds) == 0) {
			return nil, false
		}
		out = append(out, c)
	}
	return out, len(out) > 0 && len(named) == 0
}

func members(raw json.RawMessage) ([]string, bool) {
	var ms []member
	if err := json.Unmarshal(raw, &ms); err != nil || ms == nil || len(ms) > maxMembers {
		return nil, false
	}
	ids := make([]string, 0, len(ms))
	for _, m := range ms {
		if m.Value == "" || len(m.Value) > maxValue {
			return nil, false
		}
		ids = append(ids, m.Value)
	}
	return ids, true
}

// filteredMember reads the id from `members[value eq "id"]`.
func filteredMember(path string) (string, bool) {
	const prefix = `members[value eq `
	if len(path) <= len(prefix) || !strings.EqualFold(path[:len(prefix)], prefix) || !strings.HasSuffix(path, "]") {
		return "", false
	}
	var id string
	if err := json.Unmarshal([]byte(path[len(prefix):len(path)-1]), &id); err != nil || id == "" || len(id) > maxValue {
		return "", false
	}
	return id, true
}
