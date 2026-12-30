-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- On an auth method with a scim source, only the users that source
  -- provisioned may sign in, unless this is turned off. It closes the case
  -- where a sign-in does not match the provisioned account, and deactivating
  -- the user through SCIM then does not stop that person (#1237).
  alter table scim_source
    add column require_provisioned_users boolean not null default true;
  comment on column scim_source.require_provisioned_users is
    'require_provisioned_users refuses auth tokens to users of the auth method that the source did not provision.';

  -- The user is checked, not the account the link names, so that an operator
  -- can replace a provisioned user's account: deactivating the user reaches it.
  create function auth_token_refuse_unprovisioned() returns trigger
  as $$
  begin
    if exists (
      select 1
        from auth_account a
        join scim_source s on s.auth_method_id = a.auth_method_id
       where a.public_id = new.auth_account_id
         and s.require_provisioned_users
         and not exists (
           select 1
             from scim_user_link l
             join scim_source ls on ls.public_id = l.source_id
            where ls.auth_method_id = s.auth_method_id
              and l.user_id = a.iam_user_id
         )
    ) then
      raise exception 'user was not provisioned by the scim source of the auth method' using errcode = 'check_violation';
    end if;
    return new;
  end;
  $$ language plpgsql;
  comment on function auth_token_refuse_unprovisioned is
    'auth_token_refuse_unprovisioned refuses an auth token to a user a scim source requires to have provisioned and did not.';

  create trigger auth_token_refuse_unprovisioned before insert on auth_token
    for each row execute function auth_token_refuse_unprovisioned();
commit;
