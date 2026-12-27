-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(9);

  select wtt_load('widgets', 'iam', 'kms');

  insert into guardrail_rule
    (public_id, scope_id, match_kind, pattern, action, enabled)
  values
    ('grr_______1', 'p____bwidget', 'prefix', 'rm -rf', 'deny', true);

  select is(version::bigint, 1::bigint) from guardrail_rule where public_id = 'grr_______1';
  -- a new rule selects nothing
  select ok(not all_targets and target_ids = '{}' and selector_scope_ids = '{}'
            and role_ids = '{}' and principal_ids = '{}')
    from guardrail_rule where public_id = 'grr_______1';

  prepare require_review as
  insert into guardrail_rule (public_id, scope_id, match_kind, pattern, action, enabled)
  values ('grr_______2', 'p____bwidget', 'prefix', 'id', 'require_review', true);
  select throws_ok('require_review', '23514', null, 'require_review succeeded');

  prepare allow_action as
  insert into guardrail_rule (public_id, scope_id, match_kind, pattern, action, enabled)
  values ('grr_______2', 'p____bwidget', 'prefix', 'id', 'allow', true);
  select throws_ok('allow_action', '23514', null, 'allow succeeded');

  prepare bad_kind as
  insert into guardrail_rule (public_id, scope_id, match_kind, pattern, action, enabled)
  values ('grr_______2', 'p____bwidget', 'glob', 'id', 'deny', true);
  select throws_ok('bad_kind', '23514', null, 'unknown match kind succeeded');

  prepare empty_pattern as
  insert into guardrail_rule (public_id, scope_id, match_kind, pattern, action, enabled)
  values ('grr_______2', 'p____bwidget', 'prefix', '', 'deny', true);
  select throws_ok('empty_pattern', '23514', null, 'empty pattern succeeded');

  prepare no_enabled as
  insert into guardrail_rule (public_id, scope_id, match_kind, pattern, action)
  values ('grr_______2', 'p____bwidget', 'prefix', 'id', 'deny');
  select throws_ok('no_enabled', '23502', null, 'rule without enabled succeeded');

  prepare change_scope as
  update guardrail_rule set scope_id = 'o_____widget' where public_id = 'grr_______1';
  select throws_ok('change_scope', '23601', null, 'scope change succeeded');

  update guardrail_rule set enabled = false where public_id = 'grr_______1';
  select is(version::bigint, 2::bigint) from guardrail_rule where public_id = 'grr_______1';

  select * from finish();
rollback;
