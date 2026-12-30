-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

-- recorded_session_id keeps the id of the recorded session after the session
-- is deleted.

begin;
  select plan(4);
  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets', 'sessions');

  insert into recording_session
    (public_id,      storage_bucket_id, session_id,     target_org_id)
  values
    ('sr_________9', 'sb_________g',    's1_____clare', 'o_____colors');

  select is(recorded_session_id::text, 's1_____clare')
    from recording_session where public_id = 'sr_________9';

  prepare change_recorded_session_id as
    update recording_session set recorded_session_id = 's1______cora' where public_id = 'sr_________9';
  select throws_ok('change_recorded_session_id', '23601');

  delete from session where public_id = 's1_____clare';

  select ok(session_id is null) from recording_session where public_id = 'sr_________9';
  select is(recorded_session_id::text, 's1_____clare')
    from recording_session where public_id = 'sr_________9';

  select * from finish();
rollback;
