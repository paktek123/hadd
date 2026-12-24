// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package event

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type deadlineCloser struct{ left time.Duration }

func (d *deadlineCloser) Close(ctx context.Context) error {
	if dl, ok := ctx.Deadline(); ok {
		d.left = time.Until(dl)
	}
	return nil
}

func TestFlushNodes_BoundsSinkDrain(t *testing.T) {
	a, b := &deadlineCloser{}, &deadlineCloser{}
	e := &Eventer{sinkClosers: []interface{ Close(context.Context) error }{a, b}}
	require.NoError(t, e.FlushNodes(context.Background()))
	for _, c := range []*deadlineCloser{a, b} {
		assert.Positive(t, c.left)
		assert.LessOrEqual(t, c.left, sinkDrainTimeout)
	}
}
