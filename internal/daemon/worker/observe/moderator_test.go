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
