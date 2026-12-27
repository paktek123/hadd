-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(5);

  select wtt_load('widgets', 'iam', 'kms', 'auth');

  insert into auth_saml_request (auth_method_id, request_id, browser_hash, expiration_time)
  values ('apm___widget', '_r1', sha256('b'), now());
  insert into auth_saml_used_assertion (auth_method_id, assertion_hash, expiration_time)
  values ('apm___widget', sha256('a'), now());

  prepare same_request as
  insert into auth_saml_request (auth_method_id, request_id, browser_hash, expiration_time)
  values ('apm___widget', '_r1', sha256('c'), now());
  select throws_ok('same_request', '23505', null, 'request id reused');

  prepare replay as
  insert into auth_saml_used_assertion (auth_method_id, assertion_hash, expiration_time)
  values ('apm___widget', sha256('a'), now());
  select throws_ok('replay', '23505', null, 'assertion recorded twice');

  prepare short_hash as
  insert into auth_saml_request (auth_method_id, request_id, browser_hash, expiration_time)
  values ('apm___widget', '_r2', '\x01'::bytea, now());
  select throws_ok('short_hash', '23514', null, 'short hash accepted');

  prepare unknown_method as
  insert into auth_saml_used_assertion (auth_method_id, assertion_hash, expiration_time)
  values ('am___nothing', sha256('a'), now());
  select throws_ok('unknown_method', '23503', null, 'unknown auth method accepted');

  select has_table('auth_saml_request');

  select * from finish();
rollback;
