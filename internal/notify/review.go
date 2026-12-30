// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package notify

import (
	"context"
	"strings"
	"time"
)

// KindReviewRequested reports that a command is held by a guardrail rule that
// requires review. A destination receives it only when its list of kinds names
// it: an empty list means the access request kinds only.
const KindReviewRequested Kind = "review_requested"

const (
	reviewRequestedType = "guardrail_review.requested"
	reviewSummary       = "A command is held by a guardrail rule and waits for review."
)

// MaxReviewsInFlight bounds the review notifications being delivered at once.
const MaxReviewsInFlight = 32

// KindOfType returns the kind that selects events of the given type.
func KindOfType(eventType string) (Kind, bool) {
	if eventType == reviewRequestedType {
		return KindReviewRequested, true
	}
	k, ok := strings.CutPrefix(eventType, accessRequestTypePrefix)
	if _, known := summaries[Kind(k)]; !ok || !known {
		return "", false
	}
	return Kind(k), true
}

func typeOfKind(k Kind) string {
	if k == KindReviewRequested {
		return reviewRequestedType
	}
	return accessRequestTypePrefix + string(k)
}

// ReviewDispatcher tells destinations that a guardrail command review waits.
// It never holds up the caller, who is answering a worker.
type ReviewDispatcher struct {
	ctx    context.Context
	n      Notifier
	onFail func(reviewId string)
	slots  chan struct{}
}

// NewReviewDispatcher returns a dispatcher. Deliveries stop when ctx ends.
// onFail is told about each notification that could not be delivered; it gets
// the review id only, because an error may carry a destination URL or secret.
func NewReviewDispatcher(ctx context.Context, n Notifier, onFail func(reviewId string)) (*ReviewDispatcher, error) {
	if ctx == nil || n == nil || onFail == nil {
		return nil, ErrInvalidFanOut
	}
	return &ReviewDispatcher{ctx: ctx, n: n, onFail: onFail, slots: make(chan struct{}, MaxReviewsInFlight)}, nil
}

// ReviewRequested sends the notification for a new review in the background.
// The event holds the review id, the project id, the time and a fixed summary:
// never the command, the rule or the people involved. With
// MaxReviewsInFlight deliveries already running it is reported as failed.
func (d *ReviewDispatcher) ReviewRequested(reviewId, projectId string) {
	select {
	case d.slots <- struct{}{}:
	default:
		d.onFail(reviewId)
		return
	}
	e := Event{
		Type:      reviewRequestedType,
		RequestID: reviewId,
		ScopeID:   projectId,
		Timestamp: time.Now().UTC(),
		Summary:   reviewSummary,
	}
	go func() {
		defer func() { <-d.slots }()
		if err := d.n.Notify(d.ctx, e); err != nil {
			d.onFail(reviewId)
		}
	}()
}
