-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(3);

  select wtt_load('widgets', 'iam', 'kms', 'auth');

  insert into iam_user (public_id, scope_id, name)
  values ('u_requester1', 'o_____widget', 'run requester');

  insert into runbook_approval (public_id, requester_id, fingerprint, expire_time)
  values ('rbap_1', 'u_requester1', 'f', now() + interval '10 minutes');

  insert into runbook_run_parameter_reveal (approval_id, user_id)
  values ('rbap_1', 'u_requester1');

  prepare shown_again as
  insert into runbook_run_parameter_reveal (approval_id, user_id)
  values ('rbap_1', 'u_requester1');
  select throws_ok('shown_again', '23505', null, 'one user was recorded twice');

  prepare backdated as
  update runbook_run_parameter_reveal set create_time = now() - interval '1 day';
  select throws_ok('backdated', '23601', null, 'the time of a reveal was changed');

  delete from runbook_approval where public_id = 'rbap_1';
  select is(count(*), 0::bigint, 'a reveal outlived its approval') from runbook_run_parameter_reveal;

  select * from finish();
rollback;
