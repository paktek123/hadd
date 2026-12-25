// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package event

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type closeCounter struct{ closed int }

func (c *closeCounter) Close(context.Context) error {
	c.closed++
	return nil
}

func TestFlushNodesKeepSinks(t *testing.T) {
	c := &closeCounter{}
	e := &Eventer{sinkClosers: []interface{ Close(context.Context) error }{c}}

	require.NoError(t, e.FlushNodesKeepSinks(context.Background()))
	assert.Equal(t, 0, c.closed, "sinks stay open for a component that shuts down later")

	require.NoError(t, e.FlushNodes(context.Background()))
	assert.Equal(t, 1, c.closed)
}
