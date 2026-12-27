// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"sort"

	"github.com/hashicorp/hcl/hcl/ast"
)

var networkSinkKeys = map[string]map[string]bool{
	"http": {
		"url": true, "token": true, "format": true, "ca_file": true,
		"allow_private_cidrs": true, "delivery_guarantee": true,
	},
	"syslog": {
		"network": true, "address": true, "insecure_plaintext": true,
		"ca_file": true, "client_cert_file": true, "client_key_file": true,
		"server_name":         true,
		"allow_private_cidrs": true, "delivery_guarantee": true,
	},
	"otlp": {
		"url": true, "headers": true, "batch_size": true, "ca_file": true,
		"timeout": true, "allow_private_cidrs": true, "delivery_guarantee": true,
	},
}

// rejectUnknownNetworkSinkKeys fails the load when an `http` or `syslog` block
// inside an event sink carries a key that is not enforced (so options such as
// skip_verify cannot be set). Errors name keys only, never values.
func rejectUnknownNetworkSinkKeys(sink ast.Node) error {
	obj, ok := sink.(*ast.ObjectType)
	if !ok {
		return nil
	}
	// A sink has no delivery_guarantee of its own. One written next to a
	// network block would be ignored while looking like it is in force.
	outside := len(obj.List.Filter("delivery_guarantee").Items) > 0
	for block, allowed := range networkSinkKeys {
		// Two blocks would be merged: events would go to one destination only,
		// with the other block's settings, such as allow_private_cidrs.
		if len(obj.List.Filter(block).Items) > 1 {
			return fmt.Errorf("sink %q: the %q block may be given only once", block, block)
		}
		if outside && len(obj.List.Filter(block).Items) > 0 {
			return fmt.Errorf("sink %q: delivery_guarantee must be set inside the %q block", block, block)
		}
		if len(obj.List.Filter(block).Items) > 0 {
			// The same holds for every other key of the block. `format` is
			// also a key of the sink itself.
			var misplaced []string
			for k := range allowed {
				if k != "format" && len(obj.List.Filter(k).Items) > 0 {
					misplaced = append(misplaced, k)
				}
			}
			if len(misplaced) > 0 {
				sort.Strings(misplaced)
				return fmt.Errorf("sink %q: keys %v must be set inside the %q block", block, misplaced, block)
			}
		}
		for _, item := range obj.List.Filter(block).Items {
			inner, ok := item.Val.(*ast.ObjectType)
			if !ok {
				continue
			}
			if len(inner.List.Filter("headers").Items) > 1 {
				return fmt.Errorf("sink %q block: headers may be given only once", block)
			}
			var unknown []string
			for _, kv := range inner.List.Items {
				k := "?"
				if len(kv.Keys) > 0 {
					k = fmt.Sprint(kv.Keys[0].Token.Value())
				}
				if len(kv.Keys) != 1 || !allowed[k] {
					unknown = append(unknown, k)
				}
			}
			if len(unknown) > 0 {
				sort.Strings(unknown)
				return fmt.Errorf("sink %q block: unknown or unsupported keys %v", block, unknown)
			}
		}
	}
	return nil
}
