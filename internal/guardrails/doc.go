// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package guardrails holds the rule model and compiler for command guardrails
// (see docs/rfc/guardrails.md). Compile validates a rule set and selects the
// rules that apply to one session. It fails closed: any invalid rule fails the
// whole set. Controller and SSH worker code import the package, but the
// controller configuration rejects the guardrail_rules stanza and nothing uses
// the store in package ruledb, so no rule can be configured or stored yet.
package guardrails
