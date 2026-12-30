-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(8);

  select wtt_load('widgets', 'iam', 'kms', 'auth');

  insert into auth_saml_method (public_id, scope_id, name, idp_issuer, idp_sso_url, api_url)
  values ('amsaml_nogrp', 'o_____widget', 'no groups', 'https://idp.example.com', 'https://idp.example.com/sso', 'https://hadd.example.com');
  insert into auth_saml_method (public_id, scope_id, name, idp_issuer, idp_sso_url, api_url, groups_attribute)
  values ('amsaml_grps1', 'o_____widget', 'groups', 'https://idp.example.com', 'https://idp.example.com/sso', 'https://hadd.example.com', 'groups');

  prepare no_attribute as
    insert into auth_saml_managed_group (public_id, auth_method_id, filter)
    values ('mgsaml_nogrp', 'amsaml_nogrp', '"a" in "/groups"');
  select throws_ok('no_attribute', '23514');

  prepare change_attribute as
    update auth_saml_method set groups_attribute = 'other' where public_id = 'amsaml_grps1';
  select throws_ok('change_attribute', '23601');

  insert into auth_saml_managed_group (public_id, auth_method_id, filter)
  values ('mgsaml_grps1', 'amsaml_grps1', '"a" in "/groups"');
  select is(count(*), 1::bigint) from auth_managed_group where public_id = 'mgsaml_grps1';

  insert into auth_saml_account (public_id, auth_method_id, issuer, subject)
  values ('acctsaml_grp', 'amsaml_grps1', 'https://idp.example.com', 'wanda');
  insert into auth_saml_managed_group_member_account (managed_group_id, member_id)
  values ('mgsaml_grps1', 'acctsaml_grp');
  select is(count(*), 1::bigint) from auth_managed_group_member_account where managed_group_id = 'mgsaml_grps1';

  prepare change_member as
    update auth_saml_managed_group_member_account set create_time = now() where member_id = 'acctsaml_grp';
  select throws_ok('change_member', 'P0001', 'saml managed group members are immutable');

  delete from auth_saml_managed_group where public_id = 'mgsaml_grps1';
  select is(count(*), 0::bigint) from auth_managed_group where public_id = 'mgsaml_grps1';
  select is(count(*), 0::bigint) from auth_saml_managed_group_member_account where member_id = 'acctsaml_grp';
  select is(count(*), 1::bigint) from auth_saml_managed_group_deleted where public_id = 'mgsaml_grps1';

  select * from finish();
rollback;
