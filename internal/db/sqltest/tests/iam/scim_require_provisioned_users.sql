-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(4);

  select wtt_load('widgets', 'iam', 'kms', 'auth');

  insert into auth_ldap_method (public_id, scope_id, state)
  values ('amldap_wdgt', 'o_____widget', 'inactive');
  insert into auth_ldap_account (public_id, scope_id, auth_method_id, login_name)
  values ('acctldap_wdgt', 'o_____widget', 'amldap_wdgt', 'walter');
  update auth_account set iam_user_id = 'u_____walter' where public_id = 'acctldap_wdgt';
  insert into scim_source (public_id, scope_id, auth_method_id, name)
  values ('scims_widget', 'o_____widget', 'amldap_wdgt', 'idp');
  select is(require_provisioned_users, true) from scim_source where public_id = 'scims_widget';

  prepare new_token as
  insert into auth_token (public_id, auth_account_id, token, key_id)
  select 'at_unprovisiond', 'acctldap_wdgt', 'x'::bytea, 'k';
  select throws_ok('new_token', '23514', 'user was not provisioned by the scim source of the auth method', 'token created for an unprovisioned user');

  -- The key id is not a real key, so the insert gets past the trigger and fails
  -- on the foreign key.
  update scim_source set require_provisioned_users = false where public_id = 'scims_widget';
  select throws_ok('new_token', '23503', null, 'turned off');

  update scim_source set require_provisioned_users = true where public_id = 'scims_widget';
  insert into scim_user_link (user_id, source_id, account_id, user_name)
  values ('u_____walter', 'scims_widget', 'acctldap_wdgt', 'walter');
  select throws_ok('new_token', '23503', null, 'provisioned user');

  select * from finish();
rollback;
