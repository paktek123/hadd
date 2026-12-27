// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package alias

import "context"

// NewContext returns a context that records that the request named its
// resource through a. Request id resolution sets it for real requests.
func NewContext(ctx context.Context, a *Alias) context.Context {
	return setCtxAliasInfo(ctx, a)
}
