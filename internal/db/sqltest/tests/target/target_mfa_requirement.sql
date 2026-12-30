-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(6);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  prepare too_old as
    insert into target_mfa_requirement (target_id, max_age_seconds) values ('t_________wb', 43201);
  select throws_ok('too_old', '23514');
  prepare no_age as
    insert into target_mfa_requirement (target_id, max_age_seconds) values ('t_________wb', 0);
  select throws_ok('no_age', '23514');

  insert into target_mfa_requirement (target_id, max_age_seconds) values ('t_________wb', 600);
  select is(count(*), 1::bigint) from target_mfa_requirement where target_id = 't_________wb';

  prepare move_requirement as
    update target_mfa_requirement set target_id = 't_________ws' where target_id = 't_________wb';
  select throws_ok('move_requirement', '23601');

  delete from target where public_id = 't_________wb';
  select is(count(*), 0::bigint) from target_mfa_requirement where target_id = 't_________wb';

  prepare no_token as
    insert into auth_token_second_factor (token_id) values ('at_nothing__');
  select throws_ok('no_token', '23503');

  select * from finish();
rollback;
