// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package netguard

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestAttemptContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, tc := range []struct {
		ctx  context.Context
		n    int
		want time.Duration
	}{
		{ctx, 3, 20 * time.Second},
		{ctx, 1, time.Minute},
		{context.Background(), 2, 5 * time.Second},
	} {
		a, c := attemptContext(tc.ctx, 10*time.Second, tc.n)
		d, ok := a.Deadline()
		assert.True(t, ok)
		assert.InDelta(t, tc.want, time.Until(d), float64(time.Second))
		c()
	}
}
