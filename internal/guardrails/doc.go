// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

// Package guardrails holds the rule model and compiler for command guardrails
// (see docs/rfc/guardrails.md). Compile validates a rule set and selects the
// rules that apply to one session. It fails closed: any invalid rule fails the
// whole set. Rules come from the guardrail_rules stanza of the controller
// configuration and from the store in package ruledb.
package guardrails
