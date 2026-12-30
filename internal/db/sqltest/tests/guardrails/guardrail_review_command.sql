-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(4);

  select wtt_load('widgets', 'iam', 'kms', 'hosts', 'targets');

  insert into guardrail_review (public_id, rule_id, target_id, requester_id, command_hash, expire_time)
  select 'grr_test', 'rule_1', public_id, 'u_____walter', repeat('a', 64), now() + interval '1 minute'
    from target limit 1;

  prepare store_command as
  insert into guardrail_review_command (review_id, project_id, ct_command, key_id)
  select 'grr_test', p.scope_id, '\x01', v.private_id
    from iam_scope_project p, kms_data_key_version v
   limit 1;
  select lives_ok('store_command', 'a command of a pending review was refused');
  select is(count(*), 1::bigint, 'the command was not stored') from guardrail_review_command;

  update guardrail_review set state = 'denied', approver_id = 'u_____warren' where public_id = 'grr_test';
  select is(count(*), 0::bigint, 'a denied review kept its command') from guardrail_review_command;

  select throws_ok('store_command', '23601', null, 'a command was stored for a decided review');

  select * from finish();
rollback;
