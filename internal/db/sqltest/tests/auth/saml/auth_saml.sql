-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(11);

  select wtt_load('widgets', 'iam', 'kms', 'auth');

  insert into auth_saml_method (public_id, scope_id, name, idp_issuer, idp_sso_url, api_url)
  values ('amsaml_widgt', 'o_____widget', 'saml', 'https://idp.example.com', 'https://idp.example.com/sso', 'https://hadd.example.com');
  select is(count(*), 1::bigint) from auth_method where public_id = 'amsaml_widgt';

  prepare activate as
  update auth_saml_method set state = 'active-public' where public_id = 'amsaml_widgt';
  select lives_ok('activate', 'saml method not made active');

  prepare unknown_state as
  update auth_saml_method set state = 'active' where public_id = 'amsaml_widgt';
  select throws_ok('unknown_state', '23514', null, 'unknown state accepted');

  prepare http_sso as
  insert into auth_saml_method (public_id, scope_id, idp_issuer, idp_sso_url, api_url)
  values ('amsaml_http1', 'o_____widget', 'i', 'http://idp.example.com/sso', 'https://hadd.example.com');
  select throws_ok('http_sso', '23514', null, 'http sso url accepted');

  prepare http_api as
  insert into auth_saml_method (public_id, scope_id, idp_issuer, idp_sso_url, api_url)
  values ('amsaml_http2', 'o_____widget', 'i', 'https://idp.example.com/sso', 'http://hadd.example.com');
  select throws_ok('http_api', '23514', null, 'http api url accepted');

  insert into auth_saml_account (public_id, auth_method_id, issuer, subject)
  values ('acctsaml_001', 'amsaml_widgt', 'https://idp.example.com', 's1');
  select is(scope_id, 'o_____widget') from auth_saml_account where public_id = 'acctsaml_001';
  select is(count(*), 1::bigint) from auth_account where public_id = 'acctsaml_001';

  prepare same_subject as
  insert into auth_saml_account (public_id, auth_method_id, issuer, subject)
  values ('acctsaml_002', 'amsaml_widgt', 'https://idp.example.com', 's1');
  select throws_ok('same_subject', '23505', null, 'duplicate subject accepted');

  prepare change_subject as
  update auth_saml_account set subject = 's2' where public_id = 'acctsaml_001';
  select throws_ok('change_subject', null, null, 'subject changed');

  delete from auth_saml_method where public_id = 'amsaml_widgt';
  select is(count(*), 0::bigint) from auth_account where public_id = 'acctsaml_001';
  select is(count(*), 0::bigint) from auth_method where public_id = 'amsaml_widgt';

  select * from finish();
rollback;
