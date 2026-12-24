// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package policyhook

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCacheKeyIgnoresRequestTime(t *testing.T) {
	in := Input{UserID: "u_1", TargetID: "ttcp_1", RequestTime: time.Unix(1, 0)}
	a, err := cacheKey(in)
	require.NoError(t, err)
	in.RequestTime = time.Unix(2, 3)
	b, err := cacheKey(in)
	require.NoError(t, err)
	assert.Equal(t, a, b)

	in.UserID = "u_2"
	c, err := cacheKey(in)
	require.NoError(t, err)
	assert.NotEqual(t, a, c)
}
