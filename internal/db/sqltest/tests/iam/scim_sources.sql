-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(12);

  select wtt_load('widgets', 'iam', 'kms', 'auth');

  insert into auth_ldap_method (public_id, scope_id, state)
  values ('amldap_wdgt', 'o_____widget', 'inactive');
  insert into scim_source (public_id, scope_id, auth_method_id, name)
  values ('scims_widget', 'o_____widget', 'amldap_wdgt', 'idp');
  select isnt(create_time, null) from scim_source where public_id = 'scims_widget';

  prepare password_source as
  insert into scim_source (public_id, scope_id, auth_method_id, name)
  values ('scims_passwd', 'o_____widget', 'apm___widget', 'pw');
  select throws_ok('password_source', '23514', null, 'password auth method accepted');

  prepare other_scope as
  insert into scim_source (public_id, scope_id, auth_method_id, name)
  values ('scims_global', 'global', 'amldap_wdgt', 'x');
  select throws_ok('other_scope', null, null, 'auth method of another scope accepted');

  insert into scim_token (public_id, source_id, token_hash, expiration_time)
  values ('scimt_token1', 'scims_widget', sha256('a'), now() + interval '1 day');

  prepare short_hash as
  insert into scim_token (public_id, source_id, token_hash, expiration_time)
  values ('scimt_token2', 'scims_widget', '\x01'::bytea, now());
  select throws_ok('short_hash', null, null, 'short hash accepted');

  prepare extend as
  update scim_token set expiration_time = now() + interval '1 year';
  select throws_ok('extend', null, null, 'expiration changed');

  update scim_token set revoked_time = now() where public_id = 'scimt_token1';
  prepare restore as
  update scim_token set revoked_time = null where public_id = 'scimt_token1';
  select throws_ok('restore', '23514', null, 'revoked token restored');

  prepare foreign_user as
  insert into scim_user_link (user_id, source_id, account_id, user_name)
  values ('u_____walter', 'scims_widget', 'apa___walter', 'walter');
  select throws_ok('foreign_user', '23514', null, 'account of another auth method accepted');

  insert into iam_group (public_id, scope_id, name) values ('g___scim-org', 'o_____widget', 'scim');
  insert into scim_group_link (group_id, source_id, external_id)
  values ('g___scim-org', 'scims_widget', 'e1');
  select is(count(*), 1::bigint) from scim_group_link;

  prepare project_group as
  insert into scim_group_link (group_id, source_id)
  values ('g___ws-group', 'scims_widget');
  select throws_ok('project_group', '23514', null, 'group of another scope accepted');

  delete from scim_source where public_id = 'scims_widget';
  select is(count(*), 0::bigint) from scim_token;
  select is(count(*), 0::bigint) from scim_group_link;
  select is(count(*), 1::bigint) from iam_group where public_id = 'g___scim-org';

  select * from finish();
rollback;
