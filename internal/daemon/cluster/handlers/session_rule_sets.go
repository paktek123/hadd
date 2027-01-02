// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"strings"

	"github.com/paktek123/hadd/globals"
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
// once, before the service is registered. A nil holder leaves no source, so
// nothing is required.
func (ws *workerServiceServer) SetRuleSetSource(h *rulesource.Holder) {
	ws.ruleSetSource = h
}

// sessionRuleSets returns the payload for LookupSession of a session on
// targetId, which must be the stored target id, never a value from the
// request. The requirement and the rule sets are read from one snapshot.
// Without a holder there are no selectors, so nothing is required.
func (ws *workerServiceServer) sessionRuleSets(ctx context.Context, targetId string) (*services.SessionRuleSets, error) {
	if ws.ruleSetSource == nil {
		return nil, nil
	}
	view := ws.ruleSetSource.View()
	return sessionRuleSetsForWorker(ctx, view, view.RequiredKinds(targetId))
}

// requireRuleSetSupport refuses a connection to a target that requires a rule
// set, from a worker that does not say it enforces it: such a worker ignores
// the set and would relay the session without it. analyzer is what the worker
// says about the statement analyzer, which needs a model configured, and
// databaseGuardrails whether it applies guardrails to database statements.
func (ws *workerServiceServer) requireRuleSetSupport(ctx context.Context, targetId string, ruleSets, analyzer, databaseGuardrails bool) error {
	const op = "handlers.(workerServiceServer).requireRuleSetSupport"
	if ws.ruleSetSource == nil {
		return nil
	}
	for _, kind := range ws.ruleSetSource.View().RequiredKinds(targetId) {
		if !ruleSets || (kind == services.SessionRuleSet_KIND_ANALYZER && !analyzer) ||
			(kind == services.SessionRuleSet_KIND_GUARDRAILS && !databaseGuardrails && isDatabaseTarget(targetId)) {
			return errors.New(ctx, errors.InvalidParameter, op, "the worker does not support the rule sets this target requires")
		}
	}
	return nil
}

// isDatabaseTarget reports whether the statements or commands of the target's
// sessions are what guardrails inspect.
func isDatabaseTarget(targetId string) bool {
	return strings.HasPrefix(targetId, globals.PostgresTargetPrefix+"_") || strings.HasPrefix(targetId, globals.MysqlTargetPrefix+"_") ||
		strings.HasPrefix(targetId, globals.MssqlTargetPrefix+"_") || strings.HasPrefix(targetId, globals.RedisTargetPrefix+"_")
}

// databaseGuardrailsSupported reports whether the worker says it applies
// guardrails to the statements of the protocol of the target.
func databaseGuardrailsSupported(targetId string, req *services.AuthorizeConnectionRequest) bool {
	if strings.HasPrefix(targetId, globals.MssqlTargetPrefix+"_") {
		return req.GetSessionMssqlGuardrailsSupported()
	}
	if strings.HasPrefix(targetId, globals.RedisTargetPrefix+"_") {
		return req.GetSessionRedisGuardrailsSupported()
	}
	return req.GetSessionDatabaseGuardrailsSupported()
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
