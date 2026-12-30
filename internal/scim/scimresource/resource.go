// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package scimresource writes the SCIM User and Group resources (RFC 7643)
// that a server returns to a provisioning client. No SCIM endpoint exists yet.
package scimresource

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/paktek123/hadd/internal/scim/scimgroup"
	"github.com/paktek123/hadd/internal/scim/scimresponse"
	"github.com/paktek123/hadd/internal/scim/scimuser"
)

// ErrInvalid is returned for values that cannot form a resource.
var ErrInvalid = errors.New("scimresource: id and base URL are required")

// Meta describes a stored resource.
type Meta struct {
	Id      string
	BaseURL string // the https URL of the SCIM source, without a trailing slash
	Created time.Time
	Updated time.Time
}

type meta struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Location     string `json:"location"`
}

type email struct {
	Value   string `json:"value"`
	Primary bool   `json:"primary"`
}

type member struct {
	Value string `json:"value"`
	Ref   string `json:"$ref"`
}

// User is the encoded form of a user resource.
type User struct {
	Schemas     []string `json:"schemas"`
	Id          string   `json:"id"`
	ExternalId  string   `json:"externalId,omitempty"`
	UserName    string   `json:"userName"`
	DisplayName string   `json:"displayName,omitempty"`
	Active      bool     `json:"active"`
	Emails      []email  `json:"emails,omitempty"`
	Meta        meta     `json:"meta"`
}

// Group is the encoded form of a group resource.
type Group struct {
	Schemas     []string `json:"schemas"`
	Id          string   `json:"id"`
	ExternalId  string   `json:"externalId,omitempty"`
	DisplayName string   `json:"displayName"`
	Members     []member `json:"members"`
	Meta        meta     `json:"meta"`
}

func newMeta(m Meta, resourceType, path string) (meta, error) {
	u, err := url.Parse(m.BaseURL)
	if m.Id == "" || err != nil || u.Scheme != "https" || u.Host == "" || strings.HasSuffix(m.BaseURL, "/") {
		return meta{}, ErrInvalid
	}
	stamp := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	return meta{
		ResourceType: resourceType,
		Created:      stamp(m.Created),
		LastModified: stamp(m.Updated),
		Location:     m.BaseURL + "/" + path + "/" + url.PathEscape(m.Id),
	}, nil
}

// NewUser builds the resource of a stored user. A password is never part of it.
func NewUser(m Meta, u scimuser.User) (User, error) {
	md, err := newMeta(m, "User", "Users")
	if err != nil {
		return User{}, err
	}
	out := User{
		Schemas: []string{scimuser.Schema}, Id: m.Id, ExternalId: u.ExternalId, UserName: u.UserName,
		DisplayName: u.DisplayName, Active: u.Active, Meta: md,
	}
	if u.Email != "" {
		out.Emails = []email{{Value: u.Email, Primary: true}}
	}
	return out, nil
}

// NewGroup builds the resource of a stored group.
func NewGroup(m Meta, g scimgroup.Group) (Group, error) {
	md, err := newMeta(m, "Group", "Groups")
	if err != nil {
		return Group{}, err
	}
	out := Group{
		Schemas: []string{scimgroup.Schema}, Id: m.Id, ExternalId: g.ExternalId, DisplayName: g.DisplayName,
		Members: []member{}, Meta: md,
	}
	for _, id := range g.MemberIds {
		out.Members = append(out.Members, member{Value: id, Ref: m.BaseURL + "/Users/" + url.PathEscape(id)})
	}
	return out, nil
}

// Write sends a resource. A status of 201 also sets the Location header.
func Write[T User | Group](w http.ResponseWriter, status int, resource T, selection ...Selection) {
	var location string
	switch r := any(resource).(type) {
	case User:
		location = r.Meta.Location
	case Group:
		location = r.Meta.Location
	}
	var s Selection
	if len(selection) > 0 {
		s = selection[0]
	}
	b, err := Encode(s, resource)
	if err != nil {
		scimresponse.WriteError(w, http.StatusInternalServerError, "", "could not encode the resource")
		return
	}
	w.Header().Set("Content-Type", scimresponse.ContentType)
	w.Header().Set("Cache-Control", "no-store")
	if status == http.StatusCreated {
		w.Header().Set("Location", location)
	}
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
