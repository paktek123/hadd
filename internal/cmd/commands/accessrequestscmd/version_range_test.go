// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package accessrequestscmd

import (
	"math"
	"testing"

	"github.com/mitchellh/cli"
	"github.com/paktek123/hadd/api/accessrequests"
	"github.com/paktek123/hadd/internal/cmd/base"
	"github.com/stretchr/testify/assert"
)

func TestExtraFlagsHandling_VersionRange(t *testing.T) {
	for v, want := range map[int64]bool{0: true, math.MaxUint32: true, math.MaxUint32 + 2: false, -1: false} {
		c := &Command{Command: base.NewCommand(cli.NewMockUi())}
		c.FlagVersion = v
		var opts []accessrequests.Option
		assert.Equal(t, want, extraFlagsHandlingFuncImpl(c, nil, &opts), "version %d", v)
	}
}
