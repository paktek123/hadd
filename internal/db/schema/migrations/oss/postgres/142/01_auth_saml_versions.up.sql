-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- What an API needs to change and list SAML auth methods: a version, an
  -- update time, a record of deletions, and the base table kept in step with
  -- the state, as for oidc and ldap auth methods.
  alter table auth_saml_method
    add column update_time wt_timestamp,
    add column version wt_version;

  create trigger update_time_column before update on auth_saml_method
    for each row execute procedure update_time_column();
  create trigger update_version_column after update on auth_saml_method
    for each row execute procedure update_version_column();
  create trigger update_auth_method_table_update_time before update on auth_saml_method
    for each row execute procedure update_auth_method_table_update_time();
  create trigger update_auth_method_table_is_active_public_state before update on auth_saml_method
    for each row execute procedure update_auth_method_table_is_active_public_state();

  -- A method activated before this migration was not marked in the base table.
  update auth_method
     set is_active_public_state = true
   where public_id in (select public_id from auth_saml_method where state = 'active-public');

  create table auth_saml_method_deleted (
    public_id wt_public_id primary key,
    delete_time wt_timestamp not null
  );
  comment on table auth_saml_method_deleted is
    'auth_saml_method_deleted holds the ID and delete_time of every deleted SAML auth method. '
    'It is automatically trimmed of records older than 30 days by a job.';
  create index auth_saml_method_deleted_delete_time_idx on auth_saml_method_deleted (delete_time);
  create trigger insert_deleted_id after delete on auth_saml_method
    for each row execute function insert_deleted_id('auth_saml_method_deleted');
commit;
