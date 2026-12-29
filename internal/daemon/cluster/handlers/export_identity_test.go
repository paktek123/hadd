// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import "context"

// ObservePeerKeyId replaces the reader of the caller's key id until the
// returned function is called.
func ObservePeerKeyId(seen func(string)) (restore func()) {
	old := peerKeyIdFn
	peerKeyIdFn = func(ctx context.Context) string {
		id := old(ctx)
		seen(id)
		return id
	}
	return func() { peerKeyIdFn = old }
}
