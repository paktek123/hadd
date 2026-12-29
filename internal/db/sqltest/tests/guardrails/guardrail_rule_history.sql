-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(7);

  select wtt_load('widgets', 'iam', 'kms');

  insert into guardrail_rule
    (public_id, scope_id, match_kind, pattern, action, enabled)
  values
    ('grr_______h', 'p____bwidget', 'prefix', 'rm -rf', 'deny', true);
  select is(count(*)::int, 0) from guardrail_rule_history where public_id = 'grr_______h';

  -- an update that changes nothing records nothing, so it cannot collide with
  -- the record of the next change
  update guardrail_rule set pattern = pattern, enabled = enabled where public_id = 'grr_______h';
  select is(count(*)::int, 0) from guardrail_rule_history where public_id = 'grr_______h';

  -- one update records the replaced version once, despite the version bump
  update guardrail_rule set pattern = 'dd', enabled = false where public_id = 'grr_______h';
  select results_eq(
    $$select version::bigint, pattern, enabled from guardrail_rule_history where public_id = 'grr_______h'$$,
    $$values (1::bigint, 'rm -rf'::text, true)$$);

  prepare change_history as
  update guardrail_rule_history set pattern = 'x' where public_id = 'grr_______h';
  select throws_ok('change_history', '23601', null, 'history change succeeded');

  delete from guardrail_rule where public_id = 'grr_______h';
  select results_eq(
    $$select version::bigint, pattern, enabled from guardrail_rule_history where public_id = 'grr_______h' order by version$$,
    $$values (1::bigint, 'rm -rf'::text, true), (2::bigint, 'dd'::text, false)$$);
  select is(count(*)::int, 0) from guardrail_rule where public_id = 'grr_______h';

  -- deleting the scope keeps the history of its rules
  insert into guardrail_rule
    (public_id, scope_id, match_kind, pattern, action, enabled)
  values
    ('grr_______s', 'p____bwidget', 'prefix', 'id', 'deny', true);
  delete from iam_scope where public_id = 'p____bwidget';
  select is(count(*)::int, 1) from guardrail_rule_history where public_id = 'grr_______s';

  select * from finish();
rollback;
