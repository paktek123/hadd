// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/paktek123/hadd/internal/errors"
)

// dialedEndpoint returns the address the proxy handler reached the endpoint
// on. It is an error if the handler never dialled through d: the connection is
// then refused rather than reported with an empty endpoint address.
func dialedEndpoint(ctx context.Context, d *proxy.ProxyDialer) (string, uint32, error) {
	const op = "worker.dialedEndpoint"
	addr := d.LastConnectionAddr()
	if addr == nil {
		return "", 0, errors.New(ctx, errors.Internal, op, "proxy handler did not dial the endpoint")
	}
	// The ip is assigned via net.IP, so it is already formatted correctly.
	return addr.Ip(), addr.Port(), nil
}
