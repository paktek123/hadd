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

// meetingCloser returns only once the other sink is closing too, so a
// sequential drain fails with the context error.
type meetingCloser struct{ arrive, other chan struct{} }

func (m meetingCloser) Close(ctx context.Context) error {
	close(m.arrive)
	select {
	case <-m.other:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type blockingCloser struct{}

func (blockingCloser) Close(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestFlushNodes_DrainsConcurrentlyAndGivesUp(t *testing.T) {
	a, b := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	e := &Eventer{sinkClosers: []interface{ Close(context.Context) error }{meetingCloser{a, b}, meetingCloser{b, a}}}
	require.NoError(t, e.FlushNodes(ctx))

	ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	e = &Eventer{sinkClosers: []interface{ Close(context.Context) error }{blockingCloser{}}}
	start := time.Now()
	require.ErrorIs(t, e.FlushNodes(ctx), context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 5*time.Second)
}
