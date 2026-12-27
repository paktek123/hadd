-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Storage for SCIM provisioning (epic #40). No endpoint reads these tables
  -- yet.

  create table scim_source (
    public_id wt_public_id primary key,
    scope_id wt_scope_id not null,
    auth_method_id wt_public_id not null,
    name text not null
      constraint name_must_not_be_empty
        check(length(trim(name)) > 0)
      constraint name_must_be_at_most_128_bytes
        check(octet_length(name) <= 128),
    create_time wt_timestamp,
    constraint auth_method_fkey
      foreign key (scope_id, auth_method_id)
      references auth_method(scope_id, public_id)
      on delete cascade
      on update cascade,
    constraint scim_source_scope_id_name_uq unique(scope_id, name)
  );
  comment on table scim_source is
    'scim_source is a table where each row is an identity provider allowed to provision one auth method.';

  create trigger immutable_columns before update on scim_source
    for each row execute procedure immutable_columns('public_id', 'scope_id', 'auth_method_id', 'create_time');

  create trigger default_create_time_column before insert on scim_source
    for each row execute procedure default_create_time();

  create function scim_source_auth_method_type() returns trigger
  as $$
  begin
    if exists (select 1 from auth_oidc_method where public_id = new.auth_method_id)
       or exists (select 1 from auth_ldap_method where public_id = new.auth_method_id) then
      return new;
    end if;
    raise exception 'a scim source needs an oidc or ldap auth method' using errcode = '23514';
  end;
  $$ language plpgsql;
  comment on function scim_source_auth_method_type is
    'scim_source_auth_method_type refuses a source for an auth method that hadd itself holds the passwords of.';

  create trigger scim_source_auth_method_type before insert on scim_source
    for each row execute function scim_source_auth_method_type();

  create table scim_token (
    public_id wt_public_id primary key,
    source_id wt_public_id not null
      constraint scim_source_fkey
        references scim_source(public_id)
        on delete cascade
        on update cascade,
    -- only the digest of the token is stored
    token_hash bytea not null
      constraint token_hash_must_be_sha256
        check(length(token_hash) = 32)
      constraint scim_token_token_hash_uq unique,
    expiration_time timestamp with time zone not null,
    revoked_time timestamp with time zone,
    create_time wt_timestamp
  );
  comment on table scim_token is
    'scim_token is a table where each row is a bearer token of a scim source.';

  create index scim_token_source_id_idx on scim_token (source_id);

  create trigger immutable_columns before update on scim_token
    for each row execute procedure immutable_columns('public_id', 'source_id', 'token_hash', 'expiration_time', 'create_time');

  create trigger default_create_time_column before insert on scim_token
    for each row execute procedure default_create_time();

  create function scim_token_stays_revoked() returns trigger
  as $$
  begin
    if old.revoked_time is not null and new.revoked_time is distinct from old.revoked_time then
      raise exception 'a revoked scim token cannot be changed' using errcode = '23514';
    end if;
    return new;
  end;
  $$ language plpgsql;
  comment on function scim_token_stays_revoked is
    'scim_token_stays_revoked stops a revoked token from being restored.';

  create trigger scim_token_stays_revoked before update on scim_token
    for each row execute function scim_token_stays_revoked();

  -- A source may change only the users and groups it has a link to.
  create table scim_user_link (
    user_id wt_user_id primary key
      constraint iam_user_fkey
        references iam_user(public_id)
        on delete cascade
        on update cascade,
    source_id wt_public_id not null
      constraint scim_source_fkey
        references scim_source(public_id)
        on delete cascade
        on update cascade,
    account_id wt_public_id not null
      constraint auth_account_fkey
        references auth_account(public_id)
        on delete cascade
        on update cascade
      constraint scim_user_link_account_id_uq unique,
    user_name text not null
      constraint user_name_must_not_be_empty
        check(length(trim(user_name)) > 0),
    external_id text
      constraint external_id_must_not_be_empty
        check(length(external_id) > 0),
    create_time wt_timestamp,
    constraint scim_user_link_source_id_external_id_uq unique(source_id, external_id)
  );
  comment on table scim_user_link is
    'scim_user_link is a table where each row is a user that a scim source manages.';

  create unique index scim_user_link_source_id_user_name_uq
    on scim_user_link (source_id, lower(user_name));

  create trigger immutable_columns before update on scim_user_link
    for each row execute procedure immutable_columns('user_id', 'source_id', 'account_id', 'create_time');

  create trigger default_create_time_column before insert on scim_user_link
    for each row execute procedure default_create_time();

  -- The account must belong to the source's auth method and to the user.
  create function scim_user_link_validate() returns trigger
  as $$
  begin
    if not exists (
      select 1
        from scim_source s
        join auth_account a on a.auth_method_id = s.auth_method_id
       where s.public_id = new.source_id
         and a.public_id = new.account_id
         and a.iam_user_id = new.user_id
    ) then
      raise exception 'the account does not belong to the user and the auth method of the scim source' using errcode = '23514';
    end if;
    return new;
  end;
  $$ language plpgsql;
  comment on function scim_user_link_validate is
    'scim_user_link_validate stops a source from managing a user outside its auth method.';

  create trigger scim_user_link_validate before insert on scim_user_link
    for each row execute function scim_user_link_validate();

  create table scim_group_link (
    group_id wt_public_id primary key
      constraint iam_group_fkey
        references iam_group(public_id)
        on delete cascade
        on update cascade,
    source_id wt_public_id not null
      constraint scim_source_fkey
        references scim_source(public_id)
        on delete cascade
        on update cascade,
    external_id text
      constraint external_id_must_not_be_empty
        check(length(external_id) > 0),
    create_time wt_timestamp,
    constraint scim_group_link_source_id_external_id_uq unique(source_id, external_id)
  );
  comment on table scim_group_link is
    'scim_group_link is a table where each row is a group that a scim source manages.';

  create trigger immutable_columns before update on scim_group_link
    for each row execute procedure immutable_columns('group_id', 'source_id', 'create_time');

  create trigger default_create_time_column before insert on scim_group_link
    for each row execute procedure default_create_time();

  -- A source manages groups of its own scope only.
  create function scim_group_link_validate() returns trigger
  as $$
  begin
    if not exists (
      select 1
        from scim_source s
        join iam_group g on g.scope_id = s.scope_id
       where s.public_id = new.source_id
         and g.public_id = new.group_id
    ) then
      raise exception 'the group is not in the scope of the scim source' using errcode = '23514';
    end if;
    return new;
  end;
  $$ language plpgsql;
  comment on function scim_group_link_validate is
    'scim_group_link_validate stops a source from managing a group of another scope.';

  create trigger scim_group_link_validate before insert on scim_group_link
    for each row execute function scim_group_link_validate();
commit;
