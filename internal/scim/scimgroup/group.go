// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package scimgroup decodes and validates the SCIM Group resource (RFC 7643
// section 4.2). No SCIM endpoint exists yet.
package scimgroup

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode"
)

const (
	// Schema is the core Group schema.
	Schema        = "urn:ietf:params:scim:schemas:core:2.0:Group"
	maxBodyLength = 1 << 20
	maxMembers    = 10_000
	maxValue      = 512
)

// ErrInvalid is returned for a resource that must be refused.
var ErrInvalid = errors.New("scimgroup: invalid group resource")

// Group is the part of the resource that maps to a hadd group.
type Group struct {
	DisplayName string
	ExternalId  string
	MemberIds   []string // ids of users, without duplicates, in the order given
}

// Parse decodes body. displayName is required. Nested groups are refused
// because hadd groups hold users only.
func Parse(body []byte) (Group, error) {
	if len(body) > maxBodyLength {
		return Group{}, ErrInvalid
	}
	var r struct {
		Schemas     []string `json:"schemas"`
		DisplayName string   `json:"displayName"`
		ExternalId  string   `json:"externalId"`
		Members     []struct {
			Value string `json:"value"`
			Type  string `json:"type"`
		} `json:"members"`
	}
	if err := json.Unmarshal(body, &r); err != nil || !slices.Contains(r.Schemas, Schema) || len(r.Members) > maxMembers {
		return Group{}, ErrInvalid
	}
	g := Group{DisplayName: r.DisplayName, ExternalId: r.ExternalId}
	if strings.TrimSpace(g.DisplayName) == "" || !valid(g.DisplayName) || !valid(g.ExternalId) {
		return Group{}, ErrInvalid
	}
	seen := make(map[string]bool, len(r.Members))
	for _, m := range r.Members {
		if m.Value == "" || !valid(m.Value) || (m.Type != "" && !strings.EqualFold(m.Type, "User")) {
			return Group{}, ErrInvalid
		}
		if !seen[m.Value] {
			seen[m.Value] = true
			g.MemberIds = append(g.MemberIds, m.Value)
		}
	}
	return g, nil
}

func valid(s string) bool {
	return len(s) <= maxValue && !strings.ContainsFunc(s, unicode.IsControl)
}
