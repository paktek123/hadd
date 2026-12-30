// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package scimresource

import (
	"encoding/json"
	"net/url"
	"strings"
)

// Selection is the attributes and excludedAttributes parameters of a request
// (RFC 7644 section 3.9). The zero value keeps a whole resource.
type Selection struct {
	only  bool
	names map[string]map[string]bool // attribute, then sub-attribute; nil means all of it
}

// NewSelection reads the two parameters. They exclude each other; if both are
// sent, attributes wins.
func NewSelection(query url.Values) Selection {
	list, only := query.Get("attributes"), true
	if list == "" {
		list, only = query.Get("excludedAttributes"), false
	}
	s := Selection{only: only && list != "", names: map[string]map[string]bool{}}
	for _, name := range strings.Split(list, ",") {
		name = strings.ToLower(strings.TrimSpace(name))
		// The name may carry the URN of its schema (RFC 7644 3.10).
		if i := strings.LastIndexByte(name, ':'); i >= 0 {
			name = name[i+1:]
		}
		if name == "" {
			continue
		}
		name, sub, ok := strings.Cut(name, ".")
		subs, seen := s.names[name]
		switch {
		case !ok:
			s.names[name] = nil
		case !seen:
			s.names[name] = map[string]bool{sub: true}
		case subs != nil:
			subs[sub] = true
		}
	}
	return s
}

// apply takes a resource apart and keeps what was asked for. schemas and id
// are always returned.
func (s Selection) apply(b []byte) ([]byte, error) {
	if len(s.names) == 0 && !s.only {
		return b, nil
	}
	var all map[string]any
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, err
	}
	for k, v := range all {
		if k == "schemas" || k == "id" {
			continue
		}
		subs, named := s.names[strings.ToLower(k)]
		switch {
		case !named:
			if s.only {
				delete(all, k)
			}
		case subs == nil:
			if !s.only {
				delete(all, k)
			}
		default:
			s.trim(v, subs)
		}
	}
	return json.Marshal(all)
}

// trim applies the sub-attributes to a complex value or each of its values.
func (s Selection) trim(v any, subs map[string]bool) {
	switch v := v.(type) {
	case []any:
		for _, e := range v {
			s.trim(e, subs)
		}
	case map[string]any:
		for k := range v {
			if subs[strings.ToLower(k)] != s.only {
				delete(v, k)
			}
		}
	}
}

// Encode returns resource with the selection applied, ready to encode.
func Encode[T User | Group](s Selection, resource T) (json.RawMessage, error) {
	b, err := json.Marshal(resource)
	if err != nil {
		return nil, err
	}
	return s.apply(b)
}
