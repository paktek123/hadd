// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe_test

import (
	"context"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/observe"
	"github.com/paktek123/hadd/internal/session/observation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A moderator stops counting as soon as they are dropped, even while a send to
// them is still going on, and is sent nothing more.
func TestServe_DroppedModeratorIsNotAttached(t *testing.T) {
	ended := make(chan struct{})
	r := observe.Registry{Unmoderated: func(string) { close(ended) }}
	b, release := r.Join(sid)
	defer release()

	confirm := func(context.Context, string, bool) (observe.Authorization, error) {
		return observe.Authorization{SessionId: sid, UserId: uid, Role: observation.Moderator, ModerationRequired: true, Expiry: time.Now().Add(time.Hour)}, nil
	}
	sending, unblock := make(chan struct{}, 1), make(chan struct{})
	var sends int
	results := serve(t, context.Background(), &r, b, confirm, time.Hour, func(context.Context, []byte) error {
		sends++
		if sends == 1 {
			sending <- struct{}{}
			<-unblock
		}
		return nil
	})
	require.Eventually(t, func() bool {
		if !r.Moderated(sid) {
			return false
		}
		_, _ = b.Write([]byte("x"))
		return true
	}, 5*time.Second, time.Millisecond)
	<-sending
	for range observe.DefaultQueueLen + 1 {
		_, _ = b.Write([]byte("x"))
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("still counted as a moderator")
	}
	assert.False(t, r.Moderated(sid))
	close(unblock)
	got := <-results
	assert.Equal(t, observation.ReasonLagged, got.reason)
	assert.Equal(t, 1, sends)
}

// A moderator who is sent output but has not received it for longer than the
// limit stops counting; one who keeps up, or an observer, does not.
func TestServe_ModeratorLagLimit(t *testing.T) {
	const lag = 200 * time.Millisecond
	for name, tc := range map[string]struct {
		role     observation.Role
		receives bool
		dropped  bool
	}{
		"moderator who has stopped reading": {observation.Moderator, false, true},
		"moderator who keeps up":            {observation.Moderator, true, false},
		"observer who has stopped reading":  {observation.Observer, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			var r observe.Registry
			b, release := r.Join(sid)
			defer release()
			confirm := func(context.Context, string, bool) (observe.Authorization, error) {
				return observe.Authorization{SessionId: sid, UserId: uid, Role: tc.role, ModerationRequired: true, Expiry: time.Now().Add(time.Hour)}, nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			receipt := func(ctx context.Context) error {
				if tc.receives {
					return nil
				}
				<-ctx.Done()
				return ctx.Err()
			}
			done := make(chan observation.Reason, 1)
			got := make(chan struct{}, 1)
			go func() {
				reason, _ := observe.Serve(ctx, &r, confirm, noRecord, "presented", time.Hour, func(context.Context, []byte) error {
					select {
					case got <- struct{}{}:
					default:
					}
					return nil
				}, observe.WithReceipt(receipt), observe.WithModeratorLag(lag))
				done <- reason
			}()
			// Sends succeed, as they do while the network still takes them.
			require.Eventually(t, func() bool {
				_, _ = b.Write([]byte("x"))
				return len(got) == 1
			}, 5*time.Second, time.Millisecond)
			select {
			case reason := <-done:
				require.True(t, tc.dropped, "dropped: %s", reason)
				assert.Equal(t, observation.ReasonLagged, reason)
				assert.False(t, r.Moderated(sid))
			case <-time.After(5 * lag):
				require.False(t, tc.dropped, "still attached")
				cancel()
				assert.Equal(t, observation.ReasonLeft, <-done)
			}
		})
	}
}
