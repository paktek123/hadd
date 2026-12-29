-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(7);

  select wtt_load('widgets', 'iam', 'kms', 'auth');

  insert into auth_saml_method (public_id, scope_id, name, idp_issuer, idp_sso_url, api_url)
  values ('amsaml_widgt', 'o_____widget', 'saml', 'https://idp.example.com', 'https://idp.example.com/sso', 'https://hadd.example.com');
  select is(version::integer, 1) from auth_saml_method where public_id = 'amsaml_widgt';
  select is(is_active_public_state, false) from auth_method where public_id = 'amsaml_widgt';

  update auth_saml_method set state = 'active-public' where public_id = 'amsaml_widgt';
  select is(version::integer, 2) from auth_saml_method where public_id = 'amsaml_widgt';
  select is(is_active_public_state, true) from auth_method where public_id = 'amsaml_widgt';

  update auth_saml_method set state = 'active-private' where public_id = 'amsaml_widgt';
  select is(is_active_public_state, false) from auth_method where public_id = 'amsaml_widgt';

  delete from auth_saml_method where public_id = 'amsaml_widgt';
  select is(count(*), 1::bigint) from auth_saml_method_deleted where public_id = 'amsaml_widgt';
  select is(count(*), 1::bigint) from get_deletion_tables() as t where t = 'auth_saml_method_deleted';

  select * from finish();
rollback;
