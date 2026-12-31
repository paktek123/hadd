-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(5);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  insert into iam_user (public_id, scope_id, name)
  values ('u_requester1', 'o_____widget', 'review requester'),
         ('u_approver01', 'o_____widget', 'review approver');

  insert into guardrail_review (public_id, rule_id, target_id, requester_id, command_hash, expire_time)
  select 'r1', 'analyzer:rule', public_id, 'u_requester1', repeat('a', 64), now() + interval '10 minutes'
    from target limit 1;
  insert into guardrail_review (public_id, rule_id, target_id, requester_id, command_hash, expire_time)
  select 'r2', 'rule', target_id, requester_id, command_hash, expire_time from guardrail_review where public_id = 'r1';
  select is(run_even_if_blocked, false) from guardrail_review where public_id = 'r1';

  prepare while_pending as
  update guardrail_review set run_even_if_blocked = true where public_id = 'r1';
  select throws_ok('while_pending', '23601', null, 'set without an approval');

  prepare not_analyzer as
  update guardrail_review set state = 'approved', approver_id = 'u_approver01', run_even_if_blocked = true where public_id = 'r2';
  select throws_ok('not_analyzer', '23514', null, 'set on a guardrail rule review');

  prepare approve as
  update guardrail_review set state = 'approved', approver_id = 'u_approver01', run_even_if_blocked = true where public_id = 'r1';
  select lives_ok('approve');

  prepare withdraw as
  update guardrail_review set state = 'consumed', run_even_if_blocked = false where public_id = 'r1';
  select throws_ok('withdraw', '23601', null, 'changed after the approval');

  select * from finish();
rollback;
