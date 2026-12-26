// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"sort"
	"time"

	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
)

// AccessRequestsConfig is the parsed `access_requests { ... }` stanza. It is
// disabled unless enabled is set explicitly; when disabled nothing is built and
// the access-request API stays unregistered.
type AccessRequestsConfig struct {
	Enabled bool
	// MaxTTL caps the approved access duration. Required and positive when
	// Enabled is true.
	MaxTTL time.Duration
	// PendingTTL is how long a request may stay undecided. Zero selects the
	// default of 24 hours.
	PendingTTL time.Duration
	// DefaultTTL is the duration of a request that names none. Zero means a
	// request must name one.
	DefaultTTL time.Duration
}

// maxAccessRequestsTTL is the hard ceiling for access_requests.max_ttl. A larger
// value is a configuration error at startup; it is never clamped. The ceiling is
// set by the security reviewer decision on issue #322.
const maxAccessRequestsTTL = 7 * 24 * time.Hour

// accessRequestsKeys are the only keys the stanza accepts.
// require_justification is recognised but rejected: no code reads it, and
// accepting a setting that does nothing would give false assurance
// (enforcement-first).
var accessRequestsKeys = map[string]bool{
	"enabled": true, "max_ttl": true, "pending_ttl": true, "default_ttl": true, "require_justification": true,
}

// accessRequestsUnsupported are keys that parse but are not enforced yet.
var accessRequestsUnsupported = map[string]bool{
	"require_justification": true,
}

// parseAccessRequests parses the optional `access_requests { ... }` block.
// It returns nil when the block is absent.
func parseAccessRequests(root *ast.ObjectList) (*AccessRequestsConfig, error) {
	items := root.Filter("access_requests").Items
	switch len(items) {
	case 0:
		return nil, nil
	case 1:
	default:
		return nil, fmt.Errorf("too many access_requests blocks (max 1, got %d)", len(items))
	}
	obj, ok := items[0].Val.(*ast.ObjectType)
	if !ok {
		return nil, fmt.Errorf("access_requests is not a block")
	}
	var unknown, unsupported []string
	for _, kv := range obj.List.Items {
		k := "?"
		if len(kv.Keys) > 0 {
			k = fmt.Sprint(kv.Keys[0].Token.Value())
		}
		switch {
		case len(kv.Keys) != 1 || !accessRequestsKeys[k]:
			unknown = append(unknown, k)
		case accessRequestsUnsupported[k]:
			unsupported = append(unsupported, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("access_requests: unknown keys %v", unknown)
	}
	if len(unsupported) > 0 {
		sort.Strings(unsupported)
		return nil, fmt.Errorf("access_requests: keys %v are not yet supported (no enforcement exists)", unsupported)
	}
	var raw struct {
		Enabled    bool   `hcl:"enabled"`
		MaxTTL     string `hcl:"max_ttl"`
		DefaultTTL string `hcl:"default_ttl"`
		// A pointer, so that an empty value is refused instead of read as absent.
		PendingTTL *string `hcl:"pending_ttl"`
	}
	if err := hcl.DecodeObject(&raw, items[0].Val); err != nil {
		return nil, fmt.Errorf("access_requests: invalid block: %w", err)
	}
	cfg := &AccessRequestsConfig{Enabled: raw.Enabled}
	if raw.MaxTTL != "" {
		d, err := time.ParseDuration(raw.MaxTTL)
		if err != nil {
			return nil, fmt.Errorf("access_requests: max_ttl is not a valid duration")
		}
		if d <= 0 {
			return nil, fmt.Errorf("access_requests: max_ttl must be greater than zero")
		}
		// Requests ask for whole seconds, so a smaller cap refuses them all.
		if d < time.Second {
			return nil, fmt.Errorf("access_requests: max_ttl must be at least 1s")
		}
		if d > maxAccessRequestsTTL {
			return nil, fmt.Errorf("access_requests: max_ttl must not exceed %s", maxAccessRequestsTTL)
		}
		cfg.MaxTTL = d
	}
	if raw.PendingTTL != nil {
		d, err := time.ParseDuration(*raw.PendingTTL)
		if err != nil {
			return nil, fmt.Errorf("access_requests: pending_ttl is not a valid duration")
		}
		if d <= 0 {
			return nil, fmt.Errorf("access_requests: pending_ttl must be greater than zero")
		}
		if d > maxAccessRequestsTTL {
			return nil, fmt.Errorf("access_requests: pending_ttl must not exceed %s", maxAccessRequestsTTL)
		}
		cfg.PendingTTL = d
	}
	if cfg.Enabled && cfg.MaxTTL == 0 {
		return nil, fmt.Errorf("access_requests: max_ttl is required when enabled")
	}
	// An empty string is refused too: it would read as a default that is set.
	if len(obj.List.Filter("default_ttl").Items) > 0 {
		d, err := time.ParseDuration(raw.DefaultTTL)
		switch {
		case err != nil:
			return nil, fmt.Errorf("access_requests: default_ttl is not a valid duration")
		case d < time.Second || d%time.Second != 0:
			return nil, fmt.Errorf("access_requests: default_ttl must be a whole number of seconds, at least 1s")
		case d > cfg.MaxTTL:
			return nil, fmt.Errorf("access_requests: default_ttl must not exceed max_ttl")
		}
		cfg.DefaultTTL = d
	}
	return cfg, nil
}
