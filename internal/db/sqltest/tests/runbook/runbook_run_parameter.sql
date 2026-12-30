-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(6);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  insert into iam_user (public_id, scope_id, name)
  values ('u_requester1', 'o_____widget', 'run requester'),
         ('u_approver01', 'o_____widget', 'run approver');

  insert into runbook_approval (public_id, requester_id, fingerprint, expire_time)
  values ('rbap_1', 'u_requester1', 'f', now() + interval '10 minutes'),
         ('rbap_2', 'u_requester1', 'f', now() + interval '10 minutes');

  prepare insert_values as
  insert into runbook_run_parameter (approval_id, project_id, ct_parameters, key_id)
  select $1, p.scope_id, 'ct', v.private_id
    from iam_scope_project p, kms_data_key_version v
   limit 1;

  select lives_ok($$execute insert_values('rbap_1')$$);
  select lives_ok($$execute insert_values('rbap_2')$$);

  prepare too_large as
  update runbook_run_parameter set ct_parameters = convert_to(repeat('a', 131073), 'UTF8') where approval_id = 'rbap_1';
  select throws_ok('too_large', '23514', null, 'oversized ciphertext was stored');

  update runbook_approval set state = 'denied', approver_id = 'u_approver01' where public_id = 'rbap_1';
  select is(count(*), 0::bigint, 'denied approval keeps no values') from runbook_run_parameter where approval_id = 'rbap_1';
  prepare after_denial as
  insert into runbook_run_parameter (approval_id, project_id, ct_parameters, key_id)
  select 'rbap_1', p.scope_id, 'ct', v.private_id
    from iam_scope_project p, kms_data_key_version v
   limit 1;
  select throws_ok('after_denial', '23601', null, 'values stored for a denied approval');

  update runbook_approval set state = 'approved', approver_id = 'u_approver01' where public_id = 'rbap_2';
  update runbook_approval set state = 'consumed' where public_id = 'rbap_2';
  select is(count(*), 0::bigint, 'consumed approval keeps no values') from runbook_run_parameter;

  select * from finish();
rollback;
