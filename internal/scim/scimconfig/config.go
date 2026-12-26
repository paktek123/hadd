// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package scimconfig serves the SCIM service provider configuration (RFC 7643
// section 5), which tells a provisioning client what is supported. It
// advertises only PATCH and eq filtering. It is not mounted anywhere: no SCIM
// endpoint exists yet.
package scimconfig

import "net/http"

// MaxResults is the largest filtered result set advertised.
const MaxResults = 200

const document = `{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
  "patch": {"supported": true},
  "bulk": {"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
  "filter": {"supported": true, "maxResults": 200},
  "changePassword": {"supported": false},
  "sort": {"supported": false},
  "etag": {"supported": false},
  "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer token", "description": "A static bearer token issued by hadd", "primary": true}]
}`

// ServeHTTP answers GET with the configuration. The caller must authenticate
// the request before calling it.
func ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/scim+json")
	_, _ = w.Write([]byte(document))
}
