// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package patch reads the SCIM PatchOp (RFC 7644 section 3.5.2) an identity
// provider sends to activate or deactivate a user. It is not wired into an
// endpoint.
package patch

import (
	"encoding/json"
	"errors"
	"strings"
)

const (
	// MaxBytes is the largest request body accepted.
	MaxBytes = 16 * 1024
	schema   = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
)

// ErrUnsupported is returned for any request this package can not apply in
// full. An endpoint must refuse such a request as a whole, so that a
// deactivation is never reported as done when it was not.
var ErrUnsupported = errors.New("scim: unsupported patch")

type request struct {
	Schemas    []string `json:"schemas"`
	Operations []struct {
		Op    string          `json:"op"`
		Path  string          `json:"path"`
		Value json.RawMessage `json:"value"`
	} `json:"Operations"`
}

// Active returns the value the request sets "active" to. Every operation must
// replace or add "active", either with a path or as {"active": ...}; a later
// operation wins. Booleans written as the strings "true" and "false", in any
// case, are accepted because some providers send them.
func Active(body []byte) (bool, error) {
	var req request
	if len(body) > MaxBytes || json.Unmarshal(body, &req) != nil {
		return false, ErrUnsupported
	}
	if len(req.Schemas) != 1 || req.Schemas[0] != schema || len(req.Operations) == 0 {
		return false, ErrUnsupported
	}
	var active bool
	for _, op := range req.Operations {
		if !strings.EqualFold(op.Op, "replace") && !strings.EqualFold(op.Op, "add") {
			return false, ErrUnsupported
		}
		value := op.Value
		switch {
		case strings.EqualFold(op.Path, "active"):
		case op.Path == "":
			var m map[string]json.RawMessage
			if json.Unmarshal(value, &m) != nil || len(m) != 1 {
				return false, ErrUnsupported
			}
			value = m["active"]
		default:
			return false, ErrUnsupported
		}
		v, err := boolean(value)
		if err != nil {
			return false, err
		}
		active = v
	}
	return active, nil
}

func boolean(raw json.RawMessage) (bool, error) {
	s := string(raw)
	var str string
	if json.Unmarshal(raw, &str) == nil {
		s = strings.ToLower(str)
	}
	switch s {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, ErrUnsupported
}
