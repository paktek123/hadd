// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package tcp

import (
	"context"
	"net"
	"testing"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	serverpb "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandleProxyRefusesRuleSets(t *testing.T) {
	ctx := context.Background()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	sets := &serverpb.SessionRuleSets{RuleSets: []*serverpb.SessionRuleSet{{
		Kind: serverpb.SessionRuleSet_KIND_MASKING, CompiledSet: []byte("CANARY-rules"), SetHash: "h",
	}}}

	// An empty dialer would fail on Dial, so the refusal comes first.
	fn, err := handleProxy(ctx, ctx, nil, c2, &proxy.ProxyDialer{}, "sc_1234567890", nil, nil, proxy.WithSessionRuleSets(sets))
	require.Error(t, err)
	assert.Nil(t, fn)
	assert.Contains(t, err.Error(), "cannot enforce")
	assert.NotContains(t, err.Error(), "CANARY")
}
