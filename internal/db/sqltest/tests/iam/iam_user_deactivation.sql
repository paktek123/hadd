-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(4);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  insert into iam_user_deactivation (user_id) values ('u_____warren');

  prepare new_token as
  insert into auth_token (public_id, auth_account_id, token, key_id)
  select 'at_deactivatd', public_id, 'x'::bytea, 'k' from auth_account where iam_user_id = 'u_____warren' limit 1;
  select throws_ok('new_token', '23514', 'user is deactivated', 'token created for a deactivated user');

  prepare detach as
  update auth_account set iam_user_id = null where iam_user_id = 'u_____warren';
  select throws_ok('detach', '23514', null, 'account detached from a deactivated user');

  prepare delete_user as
  delete from iam_user where public_id = 'u_____warren';
  select lives_ok('delete_user', 'a deactivated user can be deleted');
  select is(count(*), 0::bigint) from iam_user_deactivation where user_id = 'u_____warren';

  select * from finish();
rollback;
