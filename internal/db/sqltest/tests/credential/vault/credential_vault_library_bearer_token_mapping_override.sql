-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

--  credential_vault_generic_library_bearer_token_mapping_override tests:
--   the insert and delete mapping override triggers and the
--   credential_vault_generic_library_list_lookup view

begin;
  select plan(7);
  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets', 'credentials');

  prepare insert_override as
    insert into credential_vault_generic_library_bearer_token_mapping_override
      (library_id,     token_attribute)
    values
      ('vl______wvl2', 'my_token');
  select lives_ok('insert_override');

  select is(count(*), 1::bigint) from credential_vault_generic_library_mapping_override where library_id = 'vl______wvl2';
  select is(token_attribute::text, 'my_token') from credential_vault_generic_library_list_lookup where public_id = 'vl______wvl2';
  select is(token_attribute::text, 'my_token') from credential_vault_library_issue_credentials where public_id = 'vl______wvl2';

  prepare delete_override as
    delete
      from credential_vault_generic_library_bearer_token_mapping_override
     where library_id = 'vl______wvl2';
  select lives_ok('delete_override');

  select is(count(*), 0::bigint) from credential_vault_generic_library_mapping_override where library_id = 'vl______wvl2';
  select is(count(*), 1::bigint)
    from credential_vault_generic_library_list_lookup
   where public_id = 'vl______wvl2'
     and token_attribute is null;

  select * from finish();
rollback;
