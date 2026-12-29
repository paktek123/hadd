// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseKubernetesDiscoveryAllowedCIDRs(t *testing.T) {
	c, err := Parse(`controller { name = "c1" }`)
	require.NoError(t, err)
	assert.Empty(t, c.Controller.KubernetesDiscoveryAllowedCIDRs)

	c, err = Parse(`controller {
		name = "c1"
		kubernetes_discovery_allowed_cidrs = ["10.20.0.0/16", "fd12::/64"]
	}`)
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("fd12::/64")},
		c.Controller.KubernetesDiscoveryAllowedCIDRs)

	for _, v := range []string{"127.0.0.0/8", "169.254.169.254/32", "0.0.0.0/0", "nope"} {
		_, err := Parse(`controller {
			name = "c1"
			kubernetes_discovery_allowed_cidrs = ["` + v + `"]
		}`)
		assert.ErrorContains(t, err, "kubernetes_discovery_allowed_cidrs", v)
	}
}
