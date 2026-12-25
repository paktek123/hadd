// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"net"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDialedEndpointRefusesNeverDialed(t *testing.T) {
	ctx := context.Background()
	d, err := proxy.NewProxyDialer(ctx, func(...proxy.Option) (net.Conn, error) { return nil, assert.AnError })
	require.NoError(t, err)
	_, _, err = dialedEndpoint(ctx, d)
	require.Error(t, err)
}
