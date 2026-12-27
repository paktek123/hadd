-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- A deactivated user gets no auth token and no session, however it
  -- authenticates. The state is stored on the user, not on a SCIM link, so
  -- removing the link does not lift it.
  create table iam_user_deactivation (
    user_id wt_user_id primary key
      constraint iam_user_fkey
        references iam_user(public_id)
        on delete cascade
        on update cascade,
    create_time wt_timestamp
  );
  comment on table iam_user_deactivation is
    'iam_user_deactivation is a table where each row is a user that may not authenticate or use sessions.';

  create trigger immutable_columns before update on iam_user_deactivation
    for each row execute procedure immutable_columns('user_id', 'create_time');
  create trigger default_create_time_column before insert on iam_user_deactivation
    for each row execute procedure default_create_time();

  -- Takes a share lock on the user before looking, so that a deactivation in
  -- progress, which locks the user for update, is waited for. Without it a
  -- token created at the same moment could survive the deactivation.
  create function refuse_deactivated_user(uid text) returns void
  as $$
  begin
    perform 1 from iam_user where public_id = uid for share;
    if exists (select 1 from iam_user_deactivation where user_id = uid) then
      raise exception 'user is deactivated' using errcode = 'check_violation';
    end if;
  end;
  $$ language plpgsql;

  create function auth_token_refuse_deactivated() returns trigger
  as $$
  begin
    perform refuse_deactivated_user(iam_user_id)
      from auth_account
     where public_id = new.auth_account_id;
    return new;
  end;
  $$ language plpgsql;
  create trigger auth_token_refuse_deactivated before insert on auth_token
    for each row execute procedure auth_token_refuse_deactivated();

  create function session_refuse_deactivated() returns trigger
  as $$
  begin
    perform refuse_deactivated_user(new.user_id);
    return new;
  end;
  $$ language plpgsql;
  create trigger session_refuse_deactivated before insert on session
    for each row execute procedure session_refuse_deactivated();

  -- An account taken off a deactivated user would get a new, active user at
  -- its next login. When the user itself is being deleted its row is already
  -- gone, so that is not refused.
  create function auth_account_keep_deactivated() returns trigger
  as $$
  begin
    if old.iam_user_id is distinct from new.iam_user_id and exists (
      select 1
        from iam_user_deactivation d
        join iam_user u on u.public_id = d.user_id
       where d.user_id = old.iam_user_id
    ) then
      raise exception 'account belongs to a deactivated user' using errcode = 'check_violation';
    end if;
    return new;
  end;
  $$ language plpgsql;
  create trigger auth_account_keep_deactivated before update on auth_account
    for each row execute procedure auth_account_keep_deactivated();
commit;
