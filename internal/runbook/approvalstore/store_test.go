// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package approvalstore

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSingleUse(t *testing.T) {
	s := New(nil)
	require.NoError(t, s.Request("ra_1", "u_req", "canary-fingerprint", time.Hour))
	require.ErrorIs(t, s.Request("ra_1", "u_req", "other", time.Hour), ErrExists)
	require.ErrorIs(t, s.Consume("ra_1", "u_req", "canary-fingerprint"), ErrNotUsable)
	require.ErrorIs(t, s.Decide("ra_1", "u_req", true), ErrSelfApproval)
	require.NoError(t, s.Decide("ra_1", "u_app", true))
	require.ErrorIs(t, s.Decide("ra_1", "u_app", false), ErrNotPending)

	err := s.Consume("ra_1", "u_req", "other")
	require.ErrorIs(t, err, ErrMismatch)
	require.NotContains(t, err.Error(), "canary")
	require.ErrorIs(t, s.Consume("ra_1", "u_other", "canary-fingerprint"), ErrNotFound)

	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.Consume("ra_1", "u_req", "canary-fingerprint") == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	require.EqualValues(t, 1, ok.Load())
}

func TestDeniedAndExpired(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := New(func() time.Time { return now })
	for _, id := range []string{"denied", "late-decision", "late-use"} {
		require.NoError(t, s.Request(id, "u_req", "f", time.Minute))
	}
	require.NoError(t, s.Decide("denied", "u_app", false))
	require.ErrorIs(t, s.Consume("denied", "u_req", "f"), ErrNotUsable)
	require.NoError(t, s.Decide("late-use", "u_app", true))
	now = now.Add(time.Minute)
	require.ErrorIs(t, s.Decide("late-decision", "u_app", true), ErrExpired)
	require.ErrorIs(t, s.Consume("late-use", "u_req", "f"), ErrExpired)
}

func TestRefuses(t *testing.T) {
	s := New(nil)
	require.ErrorIs(t, s.Request("", "u", "f", time.Hour), ErrInvalid)
	require.ErrorIs(t, s.Request("a", "", "f", time.Hour), ErrInvalid)
	require.ErrorIs(t, s.Request("a", "u", "", time.Hour), ErrInvalid)
	require.ErrorIs(t, s.Request("a", "u", "f", 0), ErrInvalid)
	require.ErrorIs(t, s.Request("a", "u", "f", MaxTTL+1), ErrInvalid)
	require.ErrorIs(t, s.Decide("a", "u_app", true), ErrNotFound)
	require.NoError(t, s.Request("a", "u", "f", time.Hour))
	require.ErrorIs(t, s.Decide("a", "", true), ErrInvalid)
}
