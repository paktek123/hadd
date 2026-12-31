-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(10);

  select wtt_load('widgets', 'iam', 'kms');

  prepare insert_rule as
  insert into analyzer_rule
    (public_id, scope_id, target_ids, all_statements, low_action, medium_action, high_action, enabled)
  values
    ('ar________1', 'p____bwidget', '{tssh_1234567890}', true, 'allow', 'warn', 'block', true);
  select lives_ok('insert_rule');
  select results_eq(
    $$select triggers, version::bigint from analyzer_rule where public_id = 'ar________1'$$,
    $$values ('{}'::text[], 1::bigint)$$);

  select throws_ok($$insert into analyzer_rule (public_id, scope_id, target_ids, all_statements, low_action, medium_action, high_action, enabled)
    values ('ar________2', 'p____bwidget', '{}', true, 'allow', 'warn', 'block', true)$$, '23514', null, 'rule without a target accepted');
  select throws_ok($$insert into analyzer_rule (public_id, scope_id, target_ids, low_action, medium_action, high_action, enabled)
    values ('ar________2', 'p____bwidget', '{tssh_1234567890}', 'allow', 'warn', 'block', true)$$, '23514', null, 'rule without a trigger accepted');
  select throws_ok($$insert into analyzer_rule (public_id, scope_id, target_ids, all_statements, triggers, low_action, medium_action, high_action, enabled)
    values ('ar________2', 'p____bwidget', '{tssh_1234567890}', true, '{rm}', 'allow', 'warn', 'block', true)$$, '23514', null, 'both kinds of trigger accepted');
  select throws_ok($$insert into analyzer_rule (public_id, scope_id, target_ids, all_statements, low_action, medium_action, high_action, enabled)
    values ('ar________2', 'p____bwidget', '{tssh_1234567890}', true, 'allow', 'warn', 'deny', true)$$, '23514', null, 'unknown action accepted');

  update analyzer_rule set enabled = false where public_id = 'ar________1';
  select is(version::int, 2) from analyzer_rule where public_id = 'ar________1';
  select throws_ok($$update analyzer_rule set scope_id = 'global' where public_id = 'ar________1'$$,
    '23601', null, 'scope change accepted');
  select throws_ok($$update analyzer_rule set target_ids = '{}' where public_id = 'ar________1'$$,
    '23514', null, 'update to no target accepted');

  delete from iam_scope where public_id = 'p____bwidget';
  select is(count(*)::int, 0) from analyzer_rule where public_id = 'ar________1';

  select * from finish();
rollback;
