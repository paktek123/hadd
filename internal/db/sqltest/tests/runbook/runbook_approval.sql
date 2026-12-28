-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(8);

  select wtt_load('widgets', 'iam', 'kms');

  insert into iam_user (public_id, scope_id, name)
  values ('u_requester1', 'o_____widget', 'approval requester'),
         ('u_approver01', 'o_____widget', 'approval approver');

  insert into runbook_approval (public_id, requester_id, fingerprint, expire_time)
  values ('a1', 'u_requester1', 'fp', now() + interval '1 hour');
  select is(state, 'pending') from runbook_approval where public_id = 'a1';

  prepare born_approved as
  insert into runbook_approval (public_id, requester_id, fingerprint, state, approver_id, expire_time)
  values ('a2', 'u_requester1', 'fp', 'approved', 'u_approver01', now() + interval '1 hour');
  select throws_ok('born_approved', '23601', null, 'insert of an approved row succeeded');

  prepare too_long as
  insert into runbook_approval (public_id, requester_id, fingerprint, expire_time)
  values ('a3', 'u_requester1', 'fp', now() + interval '8 days');
  select throws_ok('too_long', '23514', null, '8 day approval succeeded');

  prepare self_approval as
  update runbook_approval set state = 'approved', approver_id = 'u_requester1' where public_id = 'a1';
  select throws_ok('self_approval', '23514', null, 'self approval succeeded');

  prepare skip_approval as
  update runbook_approval set state = 'consumed', approver_id = 'u_approver01' where public_id = 'a1';
  select throws_ok('skip_approval', '23601', null, 'unapproved run succeeded');

  prepare change_fingerprint as
  update runbook_approval set fingerprint = 'other' where public_id = 'a1';
  select throws_ok('change_fingerprint', '23601', null, 'fingerprint change succeeded');

  update runbook_approval set state = 'approved', approver_id = 'u_approver01' where public_id = 'a1';
  update runbook_approval set state = 'consumed' where public_id = 'a1';
  select is(state, 'consumed') from runbook_approval where public_id = 'a1';

  prepare reuse as
  update runbook_approval set state = 'approved' where public_id = 'a1';
  select throws_ok('reuse', '23601', null, 'reuse succeeded');

  select * from finish();
rollback;
