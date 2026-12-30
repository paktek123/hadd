-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(7);
  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets', 'sessions');

  insert into session_masking_delivery (session_id, set_hash)
  values ('s2_____clare', repeat('a', 64));

  insert into recording_session
    (public_id,      storage_bucket_id, session_id,     state,     target_org_id)
  values
    ('sr_________1', 'sb____global',    's2_____clare', 'started', 'o_____colors');
  select results_eq(
    $$select set_hash from recording_session_masking where recording_id = 'sr_________1'$$,
    $$select repeat('a', 64)$$);

  -- a delivery after the registration, with no masking set
  insert into session_masking_delivery (session_id, set_hash)
  values ('s2_____clare', '');
  select is(count(*)::int, 2) from recording_session_masking where recording_id = 'sr_________1';

  select throws_ok($$insert into session_masking_delivery (session_id, set_hash)
    values ('s2_____clare', 'abc')$$, '23514', null, 'malformed hash accepted');
  select throws_ok($$update recording_session_masking set set_hash = '' where set_hash <> ''$$,
    '23601', null, 'recorded masking changed');
  select throws_ok($$update session_masking_delivery set set_hash = '' where set_hash <> ''$$,
    '23601', null, 'delivery changed');

  -- the record outlives the session
  delete from session where public_id = 's2_____clare';
  select is(count(*)::int, 0) from session_masking_delivery where session_id = 's2_____clare';
  select is(count(*)::int, 2) from recording_session_masking where recording_id = 'sr_________1';

  select * from finish();
rollback;
