// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"time"

	"github.com/paktek123/hadd/internal/accessrequest"
	"github.com/paktek123/hadd/internal/event"
)

// accessRequestSweepInterval is how often due access requests are expired.
const accessRequestSweepInterval = time.Minute

type accessRequestExpirer interface {
	Run(ctx context.Context, now time.Time) (accessrequest.SweepResult, error)
}

// runAccessRequestSweeper expires due requests at start and then every
// interval until ctx ends. Expiry only records what the time checks already
// enforce: an expired grant confers nothing and a stale request cannot be
// approved, whether or not a sweep has run.
func runAccessRequestSweeper(ctx context.Context, s accessRequestExpirer, interval time.Duration) {
	const op = "controller.runAccessRequestSweeper"
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if _, err := s.Run(ctx, time.Now()); err != nil && ctx.Err() == nil {
			// Fixed reason only: the error can name request ids.
			event.WriteSysEvent(ctx, op, "access request expiry sweep failed", "reason", "retrying at the next interval")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
