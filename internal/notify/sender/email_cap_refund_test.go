// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type okSender struct{ n int }

func (s *okSender) Send(context.Context, []byte) error { s.n++; return nil }

// A message the shared cap refuses was never sent, so it must not use up the
// destination's own allowance.
func TestEmailCapRefusalKeepsDestinationToken(t *testing.T) {
	now := time.Unix(0, 0)
	clock := func() time.Time { return now }
	shared, err := NewEmailCap(60, 1, clock)
	require.NoError(t, err)
	busy, quiet := &okSender{}, &okSender{}
	a, err := NewEmailLimiter(busy, EmailLimiterConfig{Cap: shared, Now: clock})
	require.NoError(t, err)
	b, err := NewEmailLimiter(quiet, EmailLimiterConfig{Cap: shared, Now: clock, Burst: 1, RatePerMinute: 1})
	require.NoError(t, err)

	ctx := context.Background()
	require.NoError(t, a.Send(ctx, nil)) // empties the shared cap
	assert.ErrorIs(t, b.Send(ctx, nil), ErrEmailRateLimited)

	now = now.Add(time.Second) // the cap refills; the destination bucket has not
	assert.NoError(t, b.Send(ctx, nil))
	assert.Equal(t, 1, quiet.n)
}
