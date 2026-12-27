-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(12);

  select wtt_load('widgets', 'iam', 'kms', 'auth');

  insert into auth_password_mfa_totp (account_id, ct_secret, key_id)
  select 'apa___walter', '\x01'::bytea, private_id from kms_data_key_version limit 1;
  select is(last_step, 0::bigint) from auth_password_mfa_totp where account_id = 'apa___walter';
  select isnt(create_time, null) from auth_password_mfa_totp where account_id = 'apa___walter';

  prepare empty_secret as
  insert into auth_password_mfa_totp (account_id, ct_secret, key_id)
  select 'apa___warren', ''::bytea, private_id from kms_data_key_version limit 1;
  select throws_ok('empty_secret', null, null, 'empty secret succeeded');

  prepare unknown_account as
  insert into auth_password_mfa_totp (account_id, ct_secret, key_id)
  select 'apa___nobody', '\x01'::bytea, private_id from kms_data_key_version limit 1;
  select throws_ok('unknown_account', null, null, 'unknown account succeeded');

  -- an unconfirmed factor may be replaced; a confirmed one only moves forward
  update auth_password_mfa_totp set confirmed_time = now(), last_step = 10 where account_id = 'apa___walter';
  prepare step_back as
  update auth_password_mfa_totp set last_step = 9 where account_id = 'apa___walter';
  select throws_ok('step_back', '23514', null, 'last_step decreased');

  prepare negative_failures as
  update auth_password_mfa_totp set failures = -1 where account_id = 'apa___walter';
  select throws_ok('negative_failures', null, null, 'negative failures succeeded');

  prepare change_account as
  update auth_password_mfa_totp set account_id = 'apa___warren' where account_id = 'apa___walter';
  select throws_ok('change_account', null, null, 'account_id changed');

  prepare short_hash as
  insert into auth_password_mfa_recovery_code (account_id, code_hash) values ('apa___walter', '\x01'::bytea);
  select throws_ok('short_hash', null, null, 'short recovery hash succeeded');

  insert into auth_password_mfa_recovery_code (account_id, code_hash)
  values ('apa___walter', sha256('a'));
  insert into auth_password_mfa_used_challenge (challenge_hash, account_id, expiration_time)
  values (sha256('c'), 'apa___walter', now());

  prepare reuse_challenge as
  insert into auth_password_mfa_used_challenge (challenge_hash, account_id, expiration_time)
  values (sha256('c'), 'apa___walter', now());
  select throws_ok('reuse_challenge', '23505', null, 'challenge used twice');

  delete from auth_password_mfa_totp where account_id = 'apa___walter';
  select is(count(*), 0::bigint) from auth_password_mfa_recovery_code;
  select is(count(*), 0::bigint) from auth_password_mfa_used_challenge;
  select has_table('auth_password_mfa_totp');

  select * from finish();
rollback;
