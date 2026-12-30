// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package notify

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type blockingNotifier struct {
	release chan struct{}
	got     chan Event
	err     error
}

func (b *blockingNotifier) Notify(_ context.Context, e Event) error {
	<-b.release
	b.got <- e
	return b.err
}

func TestReviewDispatcher(t *testing.T) {
	ctx := context.Background()
	b := &blockingNotifier{release: make(chan struct{}), got: make(chan Event, MaxReviewsInFlight), err: errors.New("https://secret.example")}
	failed := make(chan string, MaxReviewsInFlight+1)
	d, err := NewReviewDispatcher(ctx, b, func(id string) { failed <- id })
	require.NoError(t, err)

	// The caller is never held up, and no more than the limit run at once.
	for range MaxReviewsInFlight {
		d.ReviewRequested("grrv_1234567890", "p_1234567890")
	}
	d.ReviewRequested("grrv_overlimit1", "p_1234567890")
	assert.Equal(t, "grrv_overlimit1", <-failed)

	close(b.release)
	e := <-b.got
	require.NoError(t, e.Validate())
	assert.WithinDuration(t, time.Now(), e.Timestamp, time.Minute)
	e.Timestamp = time.Time{}
	assert.Equal(t, Event{Type: "guardrail_review.requested", RequestID: "grrv_1234567890", ScopeID: "p_1234567890", Summary: reviewSummary}, e)
	// A failed delivery reports the review id and nothing else.
	assert.Equal(t, "grrv_1234567890", <-failed)

	_, err = NewReviewDispatcher(ctx, nil, func(string) {})
	assert.Error(t, err)
	_, err = NewReviewDispatcher(ctx, b, nil)
	assert.Error(t, err)
}

func TestReviewKind(t *testing.T) {
	review := Event{Type: reviewRequestedType}
	access := Event{Type: "access_request.requested"}
	rec := &RecorderNotifier{}

	only, err := NewKindFilter(rec, KindReviewRequested)
	require.NoError(t, err)
	require.NoError(t, only.Notify(context.Background(), access))
	require.NoError(t, only.Notify(context.Background(), review))
	assert.Equal(t, []Event{review}, rec.Events())

	k, ok := KindOfType(reviewRequestedType)
	assert.True(t, ok)
	assert.Equal(t, KindReviewRequested, k)
	k, ok = KindOfType(access.Type)
	assert.True(t, ok)
	assert.Equal(t, KindRequested, k)
	for _, typ := range []string{"access_request.review_requested", "guardrail_review.approved", "requested", ""} {
		_, ok = KindOfType(typ)
		assert.False(t, ok, typ)
	}
}
