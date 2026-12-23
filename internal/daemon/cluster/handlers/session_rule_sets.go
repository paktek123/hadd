// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	"github.com/paktek123/hadd/internal/daemon/controller/rulesource"
	"github.com/paktek123/hadd/internal/errors"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
)

// sessionRuleSetsSource builds the SessionRuleSets payload for the required
// kinds. *rulesource.Holder implements it.
type sessionRuleSetsSource interface {
	SessionRuleSets(required []services.SessionRuleSet_Kind) (*services.SessionRuleSets, error)
}

// SetRuleSetSource installs the controller's rule set holder. It is called
// once, before the service is registered. A nil holder leaves no source, so a
// required rule set is then refused.
func (ws *workerServiceServer) SetRuleSetSource(h *rulesource.Holder) {
	// Keep the interface nil for a nil holder.
	if h == nil {
		return
	}
	ws.ruleSetSource = h
}

// sessionRuleSetsRequirementFn returns the rule set kinds the session's
// target requires. There is no target option that requires masking or
// guardrails yet, so nothing is required and LookupSession is unchanged.
// The requirement must come from stored target state, never from the
// request.
var sessionRuleSetsRequirementFn = func(context.Context, string) ([]services.SessionRuleSet_Kind, error) {
	return nil, nil
}

// sessionRuleSetsForWorker returns the payload for LookupSession. It fails
// closed:
//
//   - nothing required returns nil and does not consult src,
//   - something required with no source configured is an error,
//   - any source error (unknown, duplicate or unloaded kind) is an error with
//     fixed text, and no partial payload is returned.
//
// Errors never carry rule sources, compiled bytes or hashes.
func sessionRuleSetsForWorker(ctx context.Context, src sessionRuleSetsSource, required []services.SessionRuleSet_Kind) (*services.SessionRuleSets, error) {
	const op = "handlers.sessionRuleSetsForWorker"
	if len(required) == 0 {
		return nil, nil
	}
	if src == nil {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "session rule sets are required but no source is configured")
	}
	out, err := src.SessionRuleSets(required)
	if err != nil || out == nil || len(out.GetRuleSets()) != len(required) {
		// The source error is deliberately not wrapped.
		return nil, errors.New(ctx, errors.Internal, op, "session rule sets could not be built")
	}
	return out, nil
}
