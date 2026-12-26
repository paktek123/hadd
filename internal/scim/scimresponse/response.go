// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package scimresponse writes SCIM error and list responses (RFC 7644 sections
// 3.12 and 3.4.2) and reads the paging parameters. No SCIM endpoint exists
// yet.
package scimresponse

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
)

const (
	ContentType  = "application/scim+json"
	errorSchema  = "urn:ietf:params:scim:api:messages:2.0:Error"
	listSchema   = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	defaultCount = 100
	// MaxCount is the largest page served.
	MaxCount = 200
)

// WriteError writes an error. detail is sent to the client, so it must be a
// fixed reason, never the text of an internal error. scimType may be empty.
func WriteError(w http.ResponseWriter, status int, scimType, detail string) {
	write(w, status, struct {
		Schemas  []string `json:"schemas"`
		Status   string   `json:"status"`
		ScimType string   `json:"scimType,omitempty"`
		Detail   string   `json:"detail,omitempty"`
	}{[]string{errorSchema}, strconv.Itoa(status), scimType, detail})
}

// ErrPaging is returned for a paging parameter that is not a number.
var ErrPaging = errors.New("scimresponse: invalid paging parameter")

// Paging reads startIndex (one based) and count. As the RFC requires, a
// startIndex below one means one and a negative count means zero.
func Paging(startIndex, count string) (start, n int, err error) {
	start, n = 1, defaultCount
	if startIndex != "" {
		if start, err = strconv.Atoi(startIndex); err != nil {
			return 0, 0, ErrPaging
		}
		start = max(start, 1)
	}
	if count != "" {
		if n, err = strconv.Atoi(count); err != nil {
			return 0, 0, ErrPaging
		}
		n = min(max(n, 0), MaxCount)
	}
	return start, n, nil
}

// WriteList writes one page of resources out of total.
func WriteList[T any](w http.ResponseWriter, resources []T, total, startIndex int) {
	if resources == nil {
		resources = []T{}
	}
	write(w, http.StatusOK, struct {
		Schemas      []string `json:"schemas"`
		TotalResults int      `json:"totalResults"`
		StartIndex   int      `json:"startIndex"`
		ItemsPerPage int      `json:"itemsPerPage"`
		Resources    []T      `json:"Resources"`
	}{[]string{listSchema}, total, startIndex, len(resources), resources})
}

func write(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		status, b = http.StatusInternalServerError, []byte(`{"schemas":["`+errorSchema+`"],"status":"500"}`)
	}
	w.Header().Set("Content-Type", ContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
