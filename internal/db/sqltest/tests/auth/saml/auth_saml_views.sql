-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(6);

  select wtt_load('widgets', 'iam', 'kms', 'auth');

  insert into auth_saml_method (public_id, scope_id, name, idp_issuer, idp_sso_url, api_url)
  values ('amsaml_widgt', 'o_____widget', 'saml', 'https://idp.example.com', 'https://idp.example.com/sso', 'https://hadd.example.com');
  insert into auth_saml_certificate (auth_method_id, certificate)
  values ('amsaml_widgt', 'one'), ('amsaml_widgt', 'two');
  select is(certs, 'b25l|dHdv') from saml_auth_method_with_value_obj where public_id = 'amsaml_widgt';
  select is(is_primary_auth_method, false) from saml_auth_method_with_value_obj where public_id = 'amsaml_widgt';

  insert into auth_saml_account (public_id, auth_method_id, issuer, subject, email, full_name)
  values ('acctsaml_wid', 'amsaml_widgt', 'https://idp.example.com', 'wanda', 'wanda@example.com', 'Wanda Widget');
  insert into iam_user (public_id, scope_id) values ('u_____wanda1', 'o_____widget');
  update auth_account set iam_user_id = 'u_____wanda1' where public_id = 'acctsaml_wid';
  select is(login_name, null) from iam_user_acct_info where public_id = 'u_____wanda1';

  update iam_scope set primary_auth_method_id = 'amsaml_widgt' where public_id = 'o_____widget';
  select is(is_primary_auth_method, true) from saml_auth_method_with_value_obj where public_id = 'amsaml_widgt';
  select is(login_name, 'wanda') from iam_user_acct_info where public_id = 'u_____wanda1';
  select is(primary_account_id::text || ' ' || full_name::text || ' ' || email::text, 'acctsaml_wid Wanda Widget wanda@example.com')
    from iam_user_acct_info where public_id = 'u_____wanda1';

  select * from finish();
rollback;
