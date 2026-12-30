-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Workers enforce require_review (docs/rfc/guardrails.md), so a stored rule
  -- may now hold a command for approval.
  alter table guardrail_rule
    drop constraint action_must_be_deny,
    add constraint action_must_be_deny_or_require_review
      check(action in ('deny', 'require_review'));
commit;
