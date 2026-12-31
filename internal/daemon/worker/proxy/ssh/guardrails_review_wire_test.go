// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type neverApproves struct{}

func (neverApproves) CheckReview(context.Context, string, string, []byte) (bool, error) {
	return false, nil
}

func (neverApproves) UseApproval(context.Context, string, string, []byte, bool) (bool, error) {
	return false, nil
}

type discardGuardrails struct{}

func (discardGuardrails) Emit(context.Context, guardrails.Event) error { return nil }

// A session with a require_review rule is refused unless a review checker is
// installed, whatever the limits of the input say.
func TestGuardrailOptionsNeedReviewChecker(t *testing.T) {
	prevEmitter, prevReviews := installedGuardrailsEmitter(), installedReviewChecker()
	t.Cleanup(func() {
		InstallGuardrailsEmitter(prevEmitter)
		InstallReviewChecker(prevReviews)
	})
	InstallGuardrailsEmitter(discardGuardrails{})
	cfg := SessionConfig{Guardrails: &GuardrailsInput{
		PrincipalID: "u_1",
		Session:     guardrails.SessionInfo{TargetID: "tssh_1"},
		Limits:      guardrails.Limits{ReviewsSupported: true},
		Rules: []guardrails.Rule{{
			ID:        "r",
			Name:      "r",
			Match:     guardrails.Match{Kind: guardrails.MatchPrefix, Pattern: "reboot"},
			Action:    guardrails.ActionRequireReview,
			Selectors: guardrails.Selectors{AllTargets: true},
			Enabled:   true,
		}},
	}}

	InstallReviewChecker(nil)
	opts, err := guardrailOptions(context.Background(), cfg)
	require.Error(t, err)
	assert.Empty(t, opts)

	InstallReviewChecker(neverApproves{})
	opts, err = guardrailOptions(context.Background(), cfg)
	require.NoError(t, err)
	assert.NotEmpty(t, opts)
}
