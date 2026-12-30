// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package observe_test

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/observe"
	"github.com/paktek123/hadd/internal/session/observation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	sid = "s_1234567890"
	uid = "u_1234567890"
)

func noRecord(context.Context, observation.Event) error { return nil }

func granted(expiry time.Duration) observe.Confirmer {
	until := time.Now().Add(expiry)
	return func(context.Context, string, bool) (observe.Authorization, error) {
		return observe.Authorization{SessionId: sid, UserId: uid, Role: observation.Observer, Expiry: until}, nil
	}
}

func discard(context.Context, []byte) error { return nil }

type result struct {
	reason   observation.Reason
	attached bool
}

// serve starts Serve and waits until it has subscribed, so that writes made
// after it returns reach the observer.
func serve(t *testing.T, ctx context.Context, r *observe.Registry, b *observe.Broadcaster, confirm observe.Confirmer, recheck time.Duration, send observe.Sender) <-chan result {
	t.Helper()
	subscribed := make(chan struct{})
	var once atomic.Bool
	out := make(chan result, 1)
	go func() {
		reason, attached := observe.Serve(ctx, r, confirm, noRecord, "presented", recheck, func(ctx context.Context, p []byte) error {
			if string(p) == "ready" {
				if once.CompareAndSwap(false, true) {
					close(subscribed)
				}
				return nil
			}
			return send(ctx, p)
		})
		out <- result{reason, attached}
	}()
	deadline := time.After(5 * time.Second)
	for {
		_, _ = b.Write([]byte("ready"))
		select {
		case <-subscribed:
			return out
		case <-deadline:
			t.Fatal("observer did not attach")
		case <-time.After(time.Millisecond):
		}
	}
}

func wait(t *testing.T, c <-chan result) result {
	t.Helper()
	select {
	case r := <-c:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
		return result{}
	}
}

// Nothing is subscribed, so nothing can be sent, unless the controller confirms
// the observer for a live session.
func TestServe_Refuses(t *testing.T) {
	var r observe.Registry
	b, release := r.Join(sid)
	defer release()
	answer := func(a observe.Authorization, err error) observe.Confirmer {
		return func(context.Context, string, bool) (observe.Authorization, error) { return a, err }
	}
	later := time.Now().Add(time.Hour)
	for name, tc := range map[string]struct {
		confirm   observe.Confirmer
		presented string
		want      observation.Reason
	}{
		"no confirmer":       {nil, "presented", observation.ReasonInvalidRequest},
		"nothing presented":  {granted(time.Hour), "", observation.ReasonInvalidRequest},
		"refused":            {answer(observe.Authorization{SessionId: sid, UserId: uid, Role: observation.Observer, Expiry: later}, fmt.Errorf("%w: no", observation.ErrRefused)), "presented", observation.ReasonNotGranted},
		"controller lost":    {answer(observe.Authorization{SessionId: sid, UserId: uid, Role: observation.Observer, Expiry: later}, errors.New("unreachable")), "presented", observation.ReasonWorkerLost},
		"no session named":   {answer(observe.Authorization{UserId: uid, Role: observation.Observer, Expiry: later}, nil), "presented", observation.ReasonNotGranted},
		"no expiry":          {answer(observe.Authorization{SessionId: sid, UserId: uid, Role: observation.Observer}, nil), "presented", observation.ReasonExpired},
		"expired":            {granted(-time.Second), "presented", observation.ReasonExpired},
		"session not served": {answer(observe.Authorization{SessionId: "s_other", UserId: uid, Role: observation.Observer, Expiry: later}, nil), "presented", observation.ReasonNotLive},
	} {
		t.Run(name, func(t *testing.T) {
			reason, attached := observe.Serve(context.Background(), &r, tc.confirm, noRecord, tc.presented, time.Second, discard)
			assert.Equal(t, tc.want, reason)
			assert.False(t, attached)
		})
	}

	for range observe.DefaultMaxObservers {
		_, err := b.Subscribe()
		require.NoError(t, err)
	}
	reason, attached := observe.Serve(context.Background(), &r, granted(time.Hour), noRecord, "presented", time.Second, discard)
	assert.Equal(t, observation.ReasonTooManyObservers, reason)
	assert.False(t, attached)
}

// An observer whose sends hang is cut off, and the session's writes never wait.
func TestServe_StuckObserverDoesNotStall(t *testing.T) {
	var r observe.Registry
	b, release := r.Join(sid)
	defer release()
	got := serve(t, context.Background(), &r, b, granted(time.Hour), 50*time.Millisecond, func(ctx context.Context, _ []byte) error {
		<-ctx.Done()
		return ctx.Err()
	})
	start := time.Now()
	for range 4 * observe.DefaultQueueLen {
		_, err := b.Write([]byte("x"))
		require.NoError(t, err)
	}
	assert.Less(t, time.Since(start), time.Second)
	assert.Equal(t, result{observation.ReasonLagged, true}, wait(t, got))
}

func TestServe_Departures(t *testing.T) {
	t.Run("session ends", func(t *testing.T) {
		var r observe.Registry
		b, release := r.Join(sid)
		got := serve(t, context.Background(), &r, b, granted(time.Hour), time.Minute, discard)
		release()
		assert.Equal(t, result{observation.ReasonSessionEnded, true}, wait(t, got))
	})
	t.Run("observer leaves", func(t *testing.T) {
		var r observe.Registry
		b, release := r.Join(sid)
		defer release()
		ctx, cancel := context.WithCancel(context.Background())
		got := serve(t, ctx, &r, b, granted(time.Hour), time.Minute, discard)
		cancel()
		assert.Equal(t, result{observation.ReasonLeft, true}, wait(t, got))
	})
	t.Run("send fails", func(t *testing.T) {
		var r observe.Registry
		b, release := r.Join(sid)
		defer release()
		got := serve(t, context.Background(), &r, b, granted(time.Hour), time.Minute, func(context.Context, []byte) error {
			return errors.New("connection reset")
		})
		_, _ = b.Write([]byte("x"))
		assert.Equal(t, result{observation.ReasonLeft, true}, wait(t, got))
	})
	t.Run("authorization expires", func(t *testing.T) {
		var r observe.Registry
		b, release := r.Join(sid)
		defer release()
		got := serve(t, context.Background(), &r, b, granted(200*time.Millisecond), time.Minute, discard)
		assert.Equal(t, result{observation.ReasonExpired, true}, wait(t, got))
	})
	for name, tc := range map[string]struct {
		answer observe.Authorization
		err    error
		want   observation.Reason
	}{
		"grant removed":   {err: observation.ErrRefused, want: observation.ReasonGrantRemoved},
		"controller lost": {err: errors.New("unreachable"), want: observation.ReasonWorkerLost},
		"session changes": {answer: observe.Authorization{SessionId: "s_other", UserId: uid, Role: observation.Observer, Expiry: time.Now().Add(time.Hour)}, want: observation.ReasonNotGranted},
	} {
		t.Run(name, func(t *testing.T) {
			var r observe.Registry
			b, release := r.Join(sid)
			defer release()
			var revoked atomic.Bool
			ok := granted(time.Hour)
			var after atomic.Int32
			got := serve(t, context.Background(), &r, b, func(ctx context.Context, s string, _ bool) (observe.Authorization, error) {
				if revoked.Load() {
					return tc.answer, tc.err
				}
				return ok(ctx, s, false)
			}, 20*time.Millisecond, func(context.Context, []byte) error {
				if revoked.Load() {
					after.Add(1)
				}
				return nil
			})
			revoked.Store(true)
			time.Sleep(30 * time.Millisecond)
			after.Store(0)
			_, _ = b.Write([]byte("secret"))
			assert.Equal(t, result{tc.want, true}, wait(t, got))
			assert.Zero(t, after.Load(), "nothing is sent once the confirmation is stale")
		})
	}
}

// Every observation is on record, and an observer who can not be put on record
// gets nothing.
func TestServe_Records(t *testing.T) {
	var r observe.Registry
	b, release := r.Join(sid)
	defer release()

	var events []observation.Event
	record := func(_ context.Context, e observation.Event) error {
		require.NoError(t, e.Validate())
		events = append(events, e)
		if e.Type == observation.Attached {
			_, _ = b.Write([]byte("output"))
		}
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	reason, attached := observe.Serve(ctx, &r, granted(time.Hour), record, "presented", time.Second, func(context.Context, []byte) error {
		cancel()
		return nil
	})
	assert.True(t, attached)
	assert.Equal(t, observation.ReasonLeft, reason)
	assert.Equal(t, []observation.Event{
		{Type: observation.Attached, SessionId: sid, UserId: uid, Role: observation.Observer},
		{Type: observation.Detached, SessionId: sid, UserId: uid, Role: observation.Observer, Reason: observation.ReasonLeft},
	}, events)

	failing := func(context.Context, observation.Event) error {
		_, _ = b.Write([]byte("secret"))
		return errors.New("no audit")
	}
	sent := false
	reason, attached = observe.Serve(context.Background(), &r, granted(time.Hour), failing, "presented", time.Second, func(context.Context, []byte) error {
		sent = true
		return nil
	})
	assert.False(t, attached)
	assert.False(t, sent)
	assert.Equal(t, observation.ReasonWorkerLost, reason)

	reason, attached = observe.Serve(context.Background(), &r, granted(time.Hour), nil, "presented", time.Second, discard)
	assert.False(t, attached)
	assert.Equal(t, observation.ReasonInvalidRequest, reason)
}

// The controller hears that a moderator is watching as soon as they are, and
// not before.
func TestServe_ModeratorReportsAttached(t *testing.T) {
	var r observe.Registry
	_, release := r.Join(sid)
	defer release()

	var heard []bool
	ctx, cancel := context.WithCancel(context.Background())
	confirm := func(_ context.Context, _ string, attached bool) (observe.Authorization, error) {
		heard = append(heard, attached)
		if attached {
			cancel()
		}
		return observe.Authorization{SessionId: sid, UserId: uid, Role: observation.Moderator, Expiry: time.Now().Add(time.Hour)}, nil
	}
	_, attached := observe.Serve(ctx, &r, confirm, noRecord, "presented", time.Hour, discard)
	assert.True(t, attached)
	assert.Equal(t, []bool{false, true}, heard)
}

// Unmoderated is called when the last moderator leaves, and only then.
func TestRegistry_Moderate(t *testing.T) {
	var ended []string
	r := observe.Registry{
		Awaits:      func(id string) bool { return id == sid },
		Unmoderated: func(id string) { ended = append(ended, id) },
	}
	assert.True(t, r.Observable(sid))
	assert.False(t, r.Observable("s_0000000000"))
	assert.False(t, r.Moderated(sid))

	first, second := r.Moderate(sid), r.Moderate(sid)
	first()
	first()
	assert.True(t, r.Moderated(sid))
	assert.Empty(t, ended)
	second()
	assert.False(t, r.Moderated(sid))
	assert.Equal(t, []string{sid}, ended)
}

func TestRegistry_AwaitModerator(t *testing.T) {
	var r observe.Registry
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	assert.ErrorIs(t, r.AwaitModerator(gone, sid), context.Canceled)

	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	results := make(chan error, 20)
	for range 20 {
		go func() { results <- r.AwaitModerator(ctx, sid) }()
	}
	// Only so many connections of a session are held.
	for range 12 {
		assert.ErrorIs(t, <-results, observe.ErrTooManyWaiting)
	}
	assert.Empty(t, results)

	release := r.Moderate(sid)
	defer release()
	for range 8 {
		assert.NoError(t, <-results)
	}
	assert.NoError(t, r.AwaitModerator(ctx, sid))
}
