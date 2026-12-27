// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package scimschema serves the SCIM ResourceTypes and Schemas discovery
// documents (RFC 7644 section 4). It lists only the attributes hadd reads or
// writes. It is not mounted anywhere: no SCIM endpoint exists yet.
package scimschema

import (
	"encoding/json"
	"net/http"

	"github.com/paktek123/hadd/internal/scim/scimgroup"
	"github.com/paktek123/hadd/internal/scim/scimresponse"
	"github.com/paktek123/hadd/internal/scim/scimuser"
)

type resourceType struct {
	Schemas  []string `json:"schemas"`
	Id       string   `json:"id"`
	Name     string   `json:"name"`
	Endpoint string   `json:"endpoint"`
	Schema   string   `json:"schema"`
}

type attribute struct {
	Name          string      `json:"name"`
	Type          string      `json:"type"`
	MultiValued   bool        `json:"multiValued"`
	Required      bool        `json:"required"`
	Mutability    string      `json:"mutability"`
	Uniqueness    string      `json:"uniqueness,omitempty"`
	SubAttributes []attribute `json:"subAttributes,omitempty"`
}

type schema struct {
	Schemas    []string    `json:"schemas"`
	Id         string      `json:"id"`
	Name       string      `json:"name"`
	Attributes []attribute `json:"attributes"`
}

const (
	resourceTypeSchema = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	schemaSchema       = "urn:ietf:params:scim:schemas:core:2.0:Schema"
)

var resourceTypes = []resourceType{
	{[]string{resourceTypeSchema}, "User", "User", "/Users", scimuser.Schema},
	{[]string{resourceTypeSchema}, "Group", "Group", "/Groups", scimgroup.Schema},
}

func str(name string, required bool, uniqueness string) attribute {
	return attribute{Name: name, Type: "string", Required: required, Mutability: "readWrite", Uniqueness: uniqueness}
}

var schemas = []schema{
	{[]string{schemaSchema}, scimuser.Schema, "User", []attribute{
		str("userName", true, "server"),
		str("displayName", false, ""),
		{Name: "active", Type: "boolean", Mutability: "readWrite"},
		{Name: "emails", Type: "complex", MultiValued: true, Mutability: "readWrite", SubAttributes: []attribute{
			str("value", false, ""),
			{Name: "primary", Type: "boolean", Mutability: "readWrite"},
		}},
	}},
	{[]string{schemaSchema}, scimgroup.Schema, "Group", []attribute{
		str("displayName", true, ""),
		{Name: "members", Type: "complex", MultiValued: true, Mutability: "readWrite", SubAttributes: []attribute{
			str("value", false, ""),
		}},
	}},
}

// ResourceTypes answers GET with the list of resource types. The caller must
// authenticate the request before calling it.
func ResourceTypes(w http.ResponseWriter, r *http.Request) { serve(w, r, resourceTypes) }

// Schemas answers GET with the list of schemas. The caller must authenticate
// the request before calling it.
func Schemas(w http.ResponseWriter, r *http.Request) { serve(w, r, schemas) }

func serve[T any](w http.ResponseWriter, r *http.Request, list []T) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	// RFC 7644 section 4: a filter on these endpoints is refused.
	if r.URL.Query().Has("filter") {
		scimresponse.WriteError(w, http.StatusForbidden, "", "filtering is not allowed here")
		return
	}
	if _, err := json.Marshal(list); err != nil {
		scimresponse.WriteError(w, http.StatusInternalServerError, "", "could not encode the document")
		return
	}
	scimresponse.WriteList(w, list, len(list), 1)
}
