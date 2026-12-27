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

// Kind says what a Change does.
type Kind int

const (
	AddMembers Kind = iota + 1
	RemoveMembers
	ReplaceMembers // an empty list empties the group
	Rename
)

// Change is one operation. Changes must be applied in order.
type Change struct {
	Kind      Kind
	MemberIds []string
	Name      string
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
		var c Change
		switch {
		case strings.EqualFold(op.Path, "members") && (verb == "add" || verb == "replace"):
			ids, ok := members(op.Value)
			if !ok {
				return nil, ErrInvalid
			}
			c = Change{Kind: AddMembers, MemberIds: ids}
			if verb == "replace" {
				c.Kind = ReplaceMembers
			}
		case verb == "remove" && strings.EqualFold(op.Path, "members"):
			// Without a value this means every member (RFC 7644 3.5.2.2); a
			// value lists the members to remove, as some providers send it.
			if len(op.Value) == 0 {
				c = Change{Kind: ReplaceMembers}
				break
			}
			ids, ok := members(op.Value)
			if !ok || len(ids) == 0 {
				return nil, ErrInvalid
			}
			c = Change{Kind: RemoveMembers, MemberIds: ids}
		case verb == "remove" && len(op.Value) == 0:
			id, ok := filteredMember(op.Path)
			if !ok {
				return nil, ErrInvalid
			}
			c = Change{Kind: RemoveMembers, MemberIds: []string{id}}
		case verb == "replace" && strings.EqualFold(op.Path, "displayName"):
			var name string
			if err := json.Unmarshal(op.Value, &name); err != nil || strings.TrimSpace(name) == "" || len(name) > maxValue {
				return nil, ErrInvalid
			}
			c = Change{Kind: Rename, Name: name}
		default:
			return nil, ErrInvalid
		}
		out = append(out, c)
	}
	return out, nil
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
