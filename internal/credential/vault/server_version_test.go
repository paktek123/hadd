// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package vault

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/paktek123/hadd/internal/credential/vaultversions"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type versionClient struct {
	vaultClient
	version string
	err     error
	calls   int
}

func (c *versionClient) serverVersion() (string, error) {
	c.calls++
	return c.version, c.err
}

func TestTestedRelease(t *testing.T) {
	require.NotEmpty(t, vaultversions.Supported())
	for _, v := range vaultversions.Supported() {
		assert.True(t, testedRelease(v), v)
		assert.True(t, testedRelease(v+"+ent"), v)
	}
	for _, v := range []string{"", "1", "junk", "1.15.1", "99.0.0"} {
		assert.False(t, testedRelease(v), v)
	}
}

func TestWarnUntestedServer(t *testing.T) {
	ctx := context.Background()
	warned := func(seen *sync.Map, id string) bool {
		_, ok := seen.Load(id)
		return ok
	}
	seen := &sync.Map{}

	old := &versionClient{version: "1.15.1"}
	warnUntestedServer(ctx, seen, "csvlt_1", old)
	warnUntestedServer(ctx, seen, "csvlt_1", old)
	assert.True(t, warned(seen, "csvlt_1"))
	assert.Equal(t, 1, old.calls, "once per store")

	warnUntestedServer(ctx, seen, "csvlt_2", &versionClient{version: vaultversions.Supported()[0]})
	warnUntestedServer(ctx, seen, "csvlt_3", &versionClient{err: errors.New("sealed")})
	warnUntestedServer(ctx, seen, "csvlt_4", nil)
	for _, id := range []string{"csvlt_2", "csvlt_3", "csvlt_4"} {
		assert.False(t, warned(seen, id), id)
	}
}
