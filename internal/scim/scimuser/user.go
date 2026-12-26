// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package scimuser decodes and validates the SCIM User resource (RFC 7643
// section 4.1) that a provisioning client sends. Attributes it does not use
// are ignored, as the RFC requires; passwords are never read. No SCIM endpoint
// exists yet.
package scimuser

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode"
)

const (
	// Schema is the core User schema.
	Schema        = "urn:ietf:params:scim:schemas:core:2.0:User"
	maxBodyLength = 64 * 1024
	maxValue      = 512
)

// ErrInvalid is returned for a resource that must be refused.
var ErrInvalid = errors.New("scimuser: invalid user resource")

// User is the part of the resource that maps to a hadd user and account.
type User struct {
	UserName    string
	DisplayName string
	ExternalId  string
	Email       string // the primary email, else the first
	Active      bool   // true when the client does not say
}

// Parse decodes body. userName is required.
func Parse(body []byte) (User, error) {
	if len(body) > maxBodyLength {
		return User{}, ErrInvalid
	}
	var r struct {
		Schemas     []string `json:"schemas"`
		UserName    string   `json:"userName"`
		DisplayName string   `json:"displayName"`
		ExternalId  string   `json:"externalId"`
		Active      *bool    `json:"active"`
		Emails      []struct {
			Value   string `json:"value"`
			Primary bool   `json:"primary"`
		} `json:"emails"`
	}
	if err := json.Unmarshal(body, &r); err != nil || !slices.Contains(r.Schemas, Schema) {
		return User{}, ErrInvalid
	}
	u := User{UserName: r.UserName, DisplayName: r.DisplayName, ExternalId: r.ExternalId, Active: r.Active == nil || *r.Active}
	for i, e := range r.Emails {
		if i == 0 || e.Primary {
			u.Email = e.Value
		}
		if e.Primary {
			break
		}
	}
	if strings.TrimSpace(u.UserName) == "" {
		return User{}, ErrInvalid
	}
	for _, s := range []string{u.UserName, u.DisplayName, u.ExternalId, u.Email} {
		if len(s) > maxValue || strings.ContainsFunc(s, unicode.IsControl) {
			return User{}, ErrInvalid
		}
	}
	return u, nil
}
