// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"fmt"

	"github.com/paktek123/hadd/internal/daemon/controller/handlers/guardrailreviews"
	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/guardrails/reviewaccess"
	"github.com/paktek123/hadd/internal/guardrails/reviewdb"
)

// guardrailReviewAudit records views and decisions of command reviews: ids
// only, never a command.
type guardrailReviewAudit struct{}

// Emit implements reviewaccess.Emitter.
func (guardrailReviewAudit) Emit(ctx context.Context, e reviewaccess.Event) error {
	msg := fmt.Sprintf("guardrail_review.%s review_id=%s principal_id=%s scope_id=%s target_id=%s rule_id=%s",
		e.Op, e.ReviewID, e.UserID, e.ProjectID, e.TargetID, e.RuleID)
	if e.RunEvenIfBlocked {
		msg += " run_even_if_blocked=true"
	}
	return writeFeatureAudit(ctx, "controller.guardrailReviewAudit", msg)
}

// buildGuardrailReviewServer returns nil, leaving the API unregistered, when it
// cannot be built.
func buildGuardrailReviewServer(ctx context.Context, c *Controller) *guardrailreviews.Service {
	const op = "controller.buildGuardrailReviewServer"
	rw := db.New(c.conf.Database)
	reviews, err := reviewdb.New(rw, rw)
	if err == nil {
		var commands *reviewdb.CommandStore
		commands, err = reviewdb.NewCommandStore(rw, rw, c.kms)
		if err == nil {
			var s *guardrailreviews.Service
			s, err = guardrailreviews.New(guardrailreviews.Config{
				Reader: rw, Reviews: reviews, Commands: commands,
				Audit: guardrailReviewAudit{}, Callers: guardrailreviews.VerifiedCallers{},
			})
			if err == nil {
				return s
			}
		}
	}
	event.WriteSysEvent(ctx, op, "guardrail review API not registered", "reason", "service could not be built")
	return nil
}
