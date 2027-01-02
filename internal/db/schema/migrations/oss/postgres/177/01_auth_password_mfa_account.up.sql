-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- The attempt counters, recovery codes and used challenges belong to the
  -- account, not to its TOTP factor, so that other kinds of second factor can
  -- use them (docs/rfc/webauthn.md, "Storage and migration").

  create table auth_password_mfa_account (
    account_id wt_public_id primary key
      constraint auth_password_account_fkey
        references auth_password_account(public_id)
        on delete cascade
        on update cascade,
    failures int not null default 0
      constraint failures_must_not_be_negative
        check(failures >= 0),
    window_start timestamp with time zone,
    locked_until timestamp with time zone,
    create_time wt_timestamp
  );
  comment on table auth_password_mfa_account is
    'auth_password_mfa_account is a table where each row is the second factor attempt state of a password account.';

  create trigger immutable_columns before update on auth_password_mfa_account
    for each row execute procedure immutable_columns('account_id', 'create_time');

  create trigger default_create_time_column before insert on auth_password_mfa_account
    for each row execute procedure default_create_time();

  insert into auth_password_mfa_account (account_id, failures, window_start, locked_until)
  select account_id, failures, window_start, locked_until
    from auth_password_mfa_totp;

  alter table auth_password_mfa_recovery_code
    drop constraint auth_password_mfa_totp_fkey,
    add constraint auth_password_mfa_account_fkey
      foreign key (account_id) references auth_password_mfa_account(account_id)
      on delete cascade on update cascade;

  alter table auth_password_mfa_used_challenge
    drop constraint auth_password_mfa_totp_fkey,
    add constraint auth_password_mfa_account_fkey
      foreign key (account_id) references auth_password_mfa_account(account_id)
      on delete cascade on update cascade;

  alter table auth_password_mfa_totp
    drop column failures,
    drop column window_start,
    drop column locked_until;

  -- TOTP is the only kind of factor, so the account's state starts with its
  -- factor and goes with it.
  create function auth_password_mfa_totp_add_account() returns trigger
  as $$
  begin
    insert into auth_password_mfa_account (account_id)
    values (new.account_id)
        on conflict (account_id) do nothing;
    return new;
  end;
  $$ language plpgsql;
  comment on function auth_password_mfa_totp_add_account is
    'auth_password_mfa_totp_add_account creates the attempt state of the account of a new TOTP factor.';

  create trigger auth_password_mfa_totp_add_account after insert on auth_password_mfa_totp
    for each row execute function auth_password_mfa_totp_add_account();

  create function auth_password_mfa_totp_remove_account() returns trigger
  as $$
  begin
    delete from auth_password_mfa_account where account_id = old.account_id;
    return old;
  end;
  $$ language plpgsql;
  comment on function auth_password_mfa_totp_remove_account is
    'auth_password_mfa_totp_remove_account removes the attempt state, recovery codes and used challenges with the TOTP factor.';

  create trigger auth_password_mfa_totp_remove_account after delete on auth_password_mfa_totp
    for each row execute function auth_password_mfa_totp_remove_account();
commit;
