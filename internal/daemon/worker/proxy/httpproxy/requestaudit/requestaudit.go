// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package requestaudit is the record of one request of an http target session,
// as set out in docs/rfc/http-target.md, and writes it as an audit event.
//
// Applications put tokens in paths, so a record carries only the first segment
// of the path. It never carries headers, bodies, query values or the host.
package requestaudit

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

const (
	// maxSegment is the largest recorded path segment, in bytes.
	maxSegment = 2048
	maxMethod  = 32
)

// Record is what is audited about one request.
type Record struct {
	SessionId    string `json:"session_id"`
	ConnectionId string `json:"connection_id"`
	Method       string `json:"method"`
	// PathPrefix is "/" and the first segment of the path, percent-encoded.
	PathPrefix    string `json:"path_prefix"`
	Status        int    `json:"status"`
	RequestBytes  int64  `json:"request_bytes"`
	ResponseBytes int64  `json:"response_bytes"`
}

// New returns the record of r, answered with status. The byte counts are those
// of the bodies. Errors never contain request content.
func New(sessionId, connectionId string, r *http.Request, status int, requestBytes, responseBytes int64) (Record, error) {
	switch {
	case sessionId == "" || connectionId == "":
		return Record{}, errors.New("request audit: missing session or connection id")
	case r == nil || r.URL == nil:
		return Record{}, errors.New("request audit: no request")
	case status < 100 || status > 599:
		return Record{}, errors.New("request audit: invalid status")
	case requestBytes < 0 || responseBytes < 0:
		return Record{}, errors.New("request audit: negative byte count")
	}
	method := r.Method
	if len(method) > maxMethod {
		method = method[:maxMethod]
	}
	return Record{
		SessionId:     sessionId,
		ConnectionId:  connectionId,
		Method:        method,
		PathPrefix:    pathPrefix(r.URL.Path),
		Status:        status,
		RequestBytes:  requestBytes,
		ResponseBytes: responseBytes,
	}, nil
}

// pathPrefix takes the decoded path, so that an encoded separator ends the
// segment as a plain one does. Servers also differ on "\" and ";" (path
// parameters, which can carry a session id), and "?" or "#" can only be here
// encoded: the segment ends at any of them.
func pathPrefix(path string) string {
	path = strings.TrimPrefix(path, "/")
	if i := strings.IndexAny(path, `/\;?#`); i >= 0 {
		path = path[:i]
	}
	out := "/" + url.PathEscape(path)
	if len(out) <= maxSegment {
		return out
	}
	out = out[:maxSegment]
	// Do not leave half an escape.
	if i := strings.LastIndexByte(out, '%'); i > len(out)-3 {
		out = out[:i]
	}
	return out
}
