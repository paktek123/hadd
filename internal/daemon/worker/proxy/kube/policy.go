// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"path"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"
)

// The requests of a session with an injected credential that the worker
// refuses (docs/rfc/kubernetes-recording.md). Errors are fixed texts: a request
// can carry secret values.
var (
	errUnclassified  = errors.New("the request cannot be classified")
	errImpersonation = errors.New("impersonation headers are not allowed")
	errUpgrade       = errors.New("this protocol upgrade is not allowed")
	errMintToken     = errors.New("creating service account tokens or certificate signing requests is not allowed")
	errSecretToken   = errors.New("writing a Secret that the cluster fills with a token is not allowed")
	errSecretBody    = errors.New("a Secret can only be written with an unencoded JSON or protobuf body")
)

// maxSecretBody is the largest request body the API server accepts.
const maxSecretBody = 3 << 20

// resourceRequest is what a request path names. It is zero for a path that is
// not a resource, such as /version.
type resourceRequest struct {
	group       string
	version     string
	namespace   string
	resource    string
	name        string
	subresource string
}

// classify reads a request path the way the API server does. A path that is
// not in canonical form is refused, so that it cannot be checked as one thing
// and served as another.
func classify(r *http.Request) (resourceRequest, bool, error) {
	var out resourceRequest
	p := r.URL.Path
	// RawPath is set when the path was not encoded the default way, as with an
	// escaped slash or an escaped letter.
	if r.URL.RawPath != "" || !strings.HasPrefix(p, "/") {
		return out, false, errUnclassified
	}
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	if path.Clean(p) != p {
		return out, false, errUnclassified
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	switch {
	case parts[0] == "api" && len(parts) > 2:
		out.version = parts[1]
		parts = parts[2:]
	case parts[0] == "apis" && len(parts) > 3:
		out.group = parts[1]
		out.version = parts[2]
		parts = parts[3:]
	default:
		return out, false, nil
	}
	switch parts[0] {
	case "watch":
		if len(parts) == 1 {
			return out, false, errUnclassified
		}
		parts = parts[1:]
	case "proxy":
		return out, false, errUnclassified
	}
	// namespaces/{namespace}/{resource}..., other than the subresources of a
	// namespace itself. A namespace is in itself, as the API server has it.
	if parts[0] == "namespaces" && len(parts) > 1 {
		out.namespace = parts[1]
	}
	if parts[0] == "namespaces" && len(parts) > 2 && parts[2] != "status" && parts[2] != "finalize" {
		parts = parts[2:]
	}
	out.resource = parts[0]
	if len(parts) > 1 {
		out.name = parts[1]
	}
	if len(parts) > 2 {
		out.subresource = parts[2]
	}
	return out, true, nil
}

// check refuses what a session with an injected credential may not send. It
// may replace r.Body with what it has read of it.
func check(r *http.Request) error {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions,
		http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return errUnclassified
	}
	for name := range r.Header {
		if strings.HasPrefix(http.CanonicalHeaderKey(name), "Impersonate-") {
			return errImpersonation
		}
	}
	for _, v := range r.Header.Values("Upgrade") {
		v = strings.TrimSpace(v)
		// Anything else, such as h2c, would carry requests that are not
		// checked one by one.
		if !strings.EqualFold(v, "websocket") && !strings.EqualFold(v, "SPDY/3.1") {
			return errUpgrade
		}
	}
	res, isResource, err := classify(r)
	if err != nil {
		return err
	}
	reads := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
	if !isResource {
		if !reads {
			return errUnclassified
		}
		return nil
	}
	switch {
	case res.group == "" && res.resource == "serviceaccounts" && res.subresource == "token":
		return errMintToken
	case reads || r.Method == http.MethodDelete:
		return nil
	case res.group == "certificates.k8s.io" && res.resource == "certificatesigningrequests":
		// Some patch types create the object, so only the ones that change
		// an existing object are let through.
		if r.Method == http.MethodPost || (r.Method == http.MethodPatch && !changesOnly(r)) {
			return errMintToken
		}
	case res.group == "" && res.resource == "secrets":
		return checkSecretWrite(r)
	}
	return nil
}

func contentType(r *http.Request) string {
	t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return ""
	}
	return t
}

// changesOnly reports whether a PATCH names one patch type that cannot create
// an object. A header that does not parse is refused, because the API server
// may still read a type from it.
func changesOnly(r *http.Request) bool {
	if len(r.Header.Values("Content-Type")) != 1 {
		return false
	}
	switch contentType(r) {
	case "application/merge-patch+json", "application/strategic-merge-patch+json", "application/json-patch+json":
		return true
	}
	return false
}

// checkSecretWrite refuses a write that names a Secret type or annotation that
// makes the cluster mint a token, which the user could then read.
func checkSecretWrite(r *http.Request) error {
	mediaType := contentType(r)
	switch mediaType {
	case protobufType,
		"application/json", "application/merge-patch+json", "application/strategic-merge-patch+json",
		"application/json-patch+json", "application/apply-patch+yaml":
	default:
		return errSecretBody
	}
	if r.Header.Get("Content-Encoding") != "" || len(r.Header.Values("Content-Type")) != 1 {
		return errSecretBody
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxSecretBody+1))
	if err != nil || len(body) > maxSecretBody {
		return errSecretBody
	}
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.TransferEncoding = nil

	if mediaType == protobufType {
		return checkProtobufSecret(body)
	}
	// Every key and string is looked at, repeated keys included, wherever it
	// is: a patch can set the type or the annotation in several shapes. A body
	// that is not one JSON value is refused, YAML among them.
	if !json.Valid(body) {
		return errSecretBody
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return errSecretBody
		}
		s, ok := tok.(string)
		if !ok {
			continue
		}
		if mintsToken(s) || strings.Contains(s, tokenAnnotation) ||
			strings.Contains(s, "kubernetes.io~1service-account.name") {
			return errSecretToken
		}
	}
}

const (
	protobufType    = "application/vnd.kubernetes.protobuf"
	tokenAnnotation = "kubernetes.io/service-account.name"
)

func mintsToken(secretType string) bool {
	return secretType == "kubernetes.io/service-account-token" || secretType == "bootstrap.kubernetes.io/token"
}

// checkProtobufSecret is the check of a protobuf body, which kubectl sends to
// create a Secret. The body is a magic number and a runtime.Unknown that holds
// the Secret. Every occurrence of a field is looked at.
func checkProtobufSecret(body []byte) error {
	envelope, ok := bytes.CutPrefix(body, []byte("k8s\x00"))
	if !ok {
		return errSecretBody
	}
	return eachField(envelope, func(num protowire.Number, v []byte) error {
		switch num {
		case 1: // TypeMeta
			return nil
		case 2: // the Secret
			return eachField(v, func(num protowire.Number, v []byte) error {
				switch {
				case num == 1: // ObjectMeta
					return eachField(v, checkAnnotation)
				case num == 3 && mintsToken(string(v)): // type
					return errSecretToken
				}
				return nil
			})
		}
		// A content encoding or type would have the Secret read another way.
		if len(v) != 0 {
			return errSecretBody
		}
		return nil
	})
}

// checkAnnotation looks at one field of an ObjectMeta.
func checkAnnotation(num protowire.Number, v []byte) error {
	if num != 12 { // annotations, a map entry each
		return nil
	}
	return eachField(v, func(num protowire.Number, v []byte) error {
		if num == 1 && string(v) == tokenAnnotation {
			return errSecretToken
		}
		return nil
	})
}

// eachField calls fn with each length delimited field of a protobuf message.
// Other fields, such as numbers, are passed over.
func eachField(b []byte, fn func(protowire.Number, []byte) error) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return errSecretBody
		}
		b = b[n:]
		if typ != protowire.BytesType {
			if n = protowire.ConsumeFieldValue(num, typ, b); n < 0 {
				return errSecretBody
			}
			b = b[n:]
			continue
		}
		v, n := protowire.ConsumeBytes(b)
		if n < 0 {
			return errSecretBody
		}
		if err := fn(num, v); err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}
