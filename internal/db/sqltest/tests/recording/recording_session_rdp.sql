-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

-- A recording can be of an rdp target as well as an ssh target, and its history
-- row can not be deleted.

begin;
  select plan(5);
  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets', 'sessions');

  insert into session
    (project_id,     target_id,      public_id,      user_id,        auth_token_id,  certificate,  endpoint)
  values
    ('p____bcolors', 'trdp______cb', 's3_____clare', 'u______clare', 'tok____clare', 'abc'::bytea, 'rdp://ep5:3389');

  insert into session_host_set_host
    (session_id,     host_set_id,    host_id)
  values
    ('s3_____clare', 'hs__st____b1', 'h___st____b1');

  insert into recording_session
    (public_id,      storage_bucket_id, session_id,     target_org_id)
  values
    ('sr_________8', 'sb____global',    's3_____clare', 'o_____colors');

  select is(h.public_id::text, 'trdp______cb')
    from recording_session r
    join target_rdp_hst h on h.history_id = r.target_hst_id
   where r.public_id = 'sr_________8';

  select is(target_history_type, 'rdp')
    from session_recording_aggregate where public_id = 'sr_________8';
  select is(target_history_name, 'Blue Color RDP Target')
    from session_recording_aggregate where public_id = 'sr_________8';
  select is(target_history_type, 'ssh')
    from session_recording_aggregate where public_id = 'sr1____clare';

  prepare delete_target_history as
    delete from target_rdp_hst where public_id = 'trdp______cb';
  select throws_ok('delete_target_history', null, null, 'deleted a history row that has a recording');

  select * from finish();
rollback;
