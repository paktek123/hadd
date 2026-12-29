-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(1);

  prepare short_hash as
    insert into session_observation_token
      (token_hash, session_id, user_id, auth_token_id, expiration_time)
    values
      ('\x01', 's_none_______', 'u_1234567890', 'at_1234567890', current_timestamp + interval '1 hour');
  select throws_ok('short_hash', '23514', null, 'a token hash must be 32 bytes');

  select * from finish();
rollback;
