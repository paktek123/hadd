-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(11);

  select wtt_load('widgets', 'iam', 'kms');

  prepare insert_rule as
  insert into masking_rule
    (public_id, scope_id, detector, enabled)
  values
    ('mr________1', 'p____bwidget', 'email', true);
  select lives_ok('insert_rule');
  select results_eq(
    $$select all_targets, target_ids, version::bigint from masking_rule where public_id = 'mr________1'$$,
    $$values (false, '{}'::text[], 1::bigint)$$);

  select throws_ok($$insert into masking_rule (public_id, scope_id, detector, enabled)
    values ('mr________2', 'p____bwidget', 'phone', true)$$, '23514', null, 'unknown detector accepted');
  select throws_ok($$insert into masking_rule (public_id, scope_id, detector, enabled)
    values ('mr________2', 'p____bwidget', 'regex', true)$$, '23514', null, 'regex rule without a pattern accepted');
  select throws_ok($$insert into masking_rule (public_id, scope_id, detector, regex, enabled)
    values ('mr________2', 'p____bwidget', 'email', 'a+', true)$$, '23514', null, 'pattern on a built-in accepted');
  select throws_ok($$insert into masking_rule (public_id, scope_id, detector, regex, enabled)
    values ('mr________2', 'p____bwidget', 'regex', repeat('a', 513), true)$$, '23514', null, 'long pattern accepted');
  select throws_ok($$insert into masking_rule (public_id, scope_id, detector, replacement, enabled)
    values ('mr________2', 'p____bwidget', 'email', repeat('a', 129), true)$$, '23514', null, 'long replacement accepted');

  update masking_rule set enabled = false where public_id = 'mr________1';
  select is(version::int, 2) from masking_rule where public_id = 'mr________1';
  select throws_ok($$update masking_rule set scope_id = 'global' where public_id = 'mr________1'$$,
    '23601', null, 'scope change accepted');

  select is(count(*)::int, 1) from oplog_ticket where name = 'masking_rule';

  delete from iam_scope where public_id = 'p____bwidget';
  select is(count(*)::int, 0) from masking_rule where public_id = 'mr________1';

  select * from finish();
rollback;
