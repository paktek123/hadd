-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- SAML managed groups (epic #45): an account is a member of the managed
  -- groups whose filter matches the groups in its last verified assertion.

  -- The assertion attribute holding the groups. Without it the auth method can
  -- have no managed groups. It is set when the method is created.
  alter table auth_saml_method
    add column groups_attribute text
      constraint groups_attribute_must_not_be_empty
        check(length(trim(groups_attribute)) > 0)
      constraint groups_attribute_too_long
        check(octet_length(groups_attribute) <= 512);

  drop trigger immutable_columns on auth_saml_method;
  create trigger immutable_columns before update on auth_saml_method
    for each row execute procedure immutable_columns('public_id', 'scope_id', 'create_time', 'groups_attribute');

  -- Replaces the view from 148/01_auth_saml_views.up.sql, adding
  -- groups_attribute as the last column.
  create or replace view saml_auth_method_with_value_obj as
    select m.public_id,
           m.scope_id,
           s.primary_auth_method_id is not null as is_primary_auth_method,
           m.name,
           m.description,
           m.create_time,
           m.update_time,
           m.version,
           m.state,
           m.idp_issuer,
           m.idp_sso_url,
           m.api_url,
           c.certs,
           m.groups_attribute
      from auth_saml_method m
      left join iam_scope s
        on s.primary_auth_method_id = m.public_id
      left join (
        -- the DER certificates, each in base64 on one line
        select auth_method_id,
               string_agg(translate(encode(certificate, 'base64'), E'\n', ''), '|' order by certificate) as certs
          from auth_saml_certificate
         group by auth_method_id
      ) c
        on c.auth_method_id = m.public_id;

  create table auth_saml_managed_group (
    public_id wt_public_id primary key,
    auth_method_id wt_public_id not null,
    name wt_name,
    description wt_description,
    create_time wt_timestamp,
    update_time wt_timestamp,
    version wt_version,
    filter wt_bexprfilter not null,
    constraint auth_saml_method_fkey
      foreign key (auth_method_id)
      references auth_saml_method(public_id)
      on delete cascade
      on update cascade,
    constraint auth_managed_group_fkey
      foreign key (auth_method_id, public_id)
      references auth_managed_group(auth_method_id, public_id)
      on delete cascade
      on update cascade,
    constraint auth_saml_managed_group_auth_method_id_name_uq
      unique(auth_method_id, name)
  );
  comment on table auth_saml_managed_group is
    'auth_saml_managed_group entries are subtypes of auth_managed_group and represent a SAML managed group.';

  create index auth_saml_managed_group_create_time_public_id_idx
    on auth_saml_managed_group (create_time desc, public_id desc);
  create index auth_saml_managed_group_update_time_public_id_idx
    on auth_saml_managed_group (update_time desc, public_id desc);

  create function auth_saml_managed_group_needs_groups_attribute() returns trigger
  as $$
  begin
    perform 1 from auth_saml_method
      where public_id = new.auth_method_id and groups_attribute is not null;
    if not found then
      raise exception 'the saml auth method has no groups attribute' using errcode = '23514';
    end if;
    return new;
  end;
  $$ language plpgsql;

  create trigger needs_groups_attribute before insert on auth_saml_managed_group
    for each row execute procedure auth_saml_managed_group_needs_groups_attribute();
  create trigger immutable_columns before update on auth_saml_managed_group
    for each row execute procedure immutable_columns('public_id', 'auth_method_id', 'create_time');
  create trigger default_create_time_column before insert on auth_saml_managed_group
    for each row execute procedure default_create_time();
  create trigger update_time_column before update on auth_saml_managed_group
    for each row execute procedure update_time_column();
  create trigger update_version_column after update on auth_saml_managed_group
    for each row execute procedure update_version_column();
  create trigger insert_managed_group_subtype before insert on auth_saml_managed_group
    for each row execute procedure insert_managed_group_subtype();
  create trigger delete_managed_group_subtype after delete on auth_saml_managed_group
    for each row execute procedure delete_managed_group_subtype();

  create table auth_saml_managed_group_deleted (
    public_id wt_public_id primary key,
    delete_time wt_timestamp not null
  );
  comment on table auth_saml_managed_group_deleted is
    'auth_saml_managed_group_deleted holds the ID and delete_time of every deleted SAML managed group. '
    'It is automatically trimmed of records older than 30 days by a job.';
  create index auth_saml_managed_group_deleted_delete_time_idx on auth_saml_managed_group_deleted (delete_time);
  create trigger insert_deleted_id after delete on auth_saml_managed_group
    for each row execute function insert_deleted_id('auth_saml_managed_group_deleted');

  create table auth_saml_managed_group_member_account (
    create_time wt_timestamp,
    managed_group_id wt_public_id
      constraint auth_saml_managed_group_fkey
        references auth_saml_managed_group(public_id)
        on delete cascade
        on update cascade,
    member_id wt_public_id
      constraint auth_saml_account_fkey
        references auth_saml_account(public_id)
        on delete cascade
        on update cascade,
    primary key (member_id, managed_group_id)
  );
  comment on table auth_saml_managed_group_member_account is
    'auth_saml_managed_group_member_account is the join table for SAML managed groups and accounts.';
  create index auth_saml_managed_group_member_account_group_idx
    on auth_saml_managed_group_member_account (managed_group_id);

  create trigger default_create_time_column before insert on auth_saml_managed_group_member_account
    for each row execute procedure default_create_time();

  create function auth_immutable_saml_managed_group_member_account() returns trigger
  as $$
  begin
    raise exception 'saml managed group members are immutable';
  end;
  $$ language plpgsql;

  create trigger immutable_member_account before update on auth_saml_managed_group_member_account
    for each row execute procedure auth_immutable_saml_managed_group_member_account();

  -- Replaces the view from 65/01_ldap.up.sql, adding SAML.
  create or replace view auth_managed_group_member_account as
    select oidc.create_time, oidc.managed_group_id, oidc.member_id
      from auth_oidc_managed_group_member_account oidc
     union
    select ldap.create_time, ldap.managed_group_id, ldap.member_id
      from auth_ldap_managed_group_member_account ldap
     union
    select saml.create_time, saml.managed_group_id, saml.member_id
      from auth_saml_managed_group_member_account saml;
commit;
