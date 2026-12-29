-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(8);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  insert into iam_user (public_id, scope_id, name)
  values ('u_requester1', 'o_____widget', 'review requester'),
         ('u_approver01', 'o_____widget', 'review approver');

  insert into guardrail_review (public_id, rule_id, target_id, requester_id, command_hash, expire_time)
  select 'r1', 'rule', public_id, 'u_requester1', repeat('a', 64), now() + interval '10 minutes'
    from target limit 1;
  select is(state, 'pending') from guardrail_review where public_id = 'r1';

  prepare duplicate as
  insert into guardrail_review (public_id, rule_id, target_id, requester_id, command_hash, expire_time)
  select 'r2', rule_id, target_id, requester_id, command_hash, expire_time from guardrail_review where public_id = 'r1';
  select throws_ok('duplicate', '23505', null, 'a second open review was stored');

  prepare too_long as
  insert into guardrail_review (public_id, rule_id, target_id, requester_id, command_hash, expire_time)
  select 'r3', 'other', target_id, requester_id, command_hash, now() + interval '2 hours' from guardrail_review where public_id = 'r1';
  select throws_ok('too_long', '23514', null, '2 hour review succeeded');

  prepare self_approval as
  update guardrail_review set state = 'approved', approver_id = 'u_requester1' where public_id = 'r1';
  select throws_ok('self_approval', '23514', null, 'self approval succeeded');

  prepare skip_approval as
  update guardrail_review set state = 'consumed', approver_id = 'u_approver01' where public_id = 'r1';
  select throws_ok('skip_approval', '23601', null, 'unapproved use succeeded');

  prepare change_command as
  update guardrail_review set command_hash = repeat('b', 64) where public_id = 'r1';
  select throws_ok('change_command', '23601', null, 'command change succeeded');

  update guardrail_review set state = 'approved', approver_id = 'u_approver01' where public_id = 'r1';
  update guardrail_review set state = 'consumed' where public_id = 'r1';
  select is(state, 'consumed') from guardrail_review where public_id = 'r1';

  prepare reuse as
  update guardrail_review set state = 'approved' where public_id = 'r1';
  select throws_ok('reuse', '23601', null, 'reuse succeeded');

  select * from finish();
rollback;
