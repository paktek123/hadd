-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Storage for the TOTP second factor of password accounts (epic #50). The
  -- authenticate flow does not read these tables yet.

  create table auth_password_mfa_totp (
    account_id wt_public_id primary key
      constraint auth_password_account_fkey
        references auth_password_account(public_id)
        on delete cascade
        on update cascade,
    -- the TOTP secret, encrypted with the scope's database key
    ct_secret bytea not null
      constraint ct_secret_must_not_be_empty
        check(length(ct_secret) > 0),
    key_id kms_private_id not null
      constraint kms_data_key_version_fkey
        references kms_data_key_version(private_id)
        on delete restrict
        on update cascade,
    -- null until the account owner has sent a first valid code
    confirmed_time timestamp with time zone,
    -- the time step of the last accepted code
    last_step bigint not null default 0
      constraint last_step_must_not_be_negative
        check(last_step >= 0),
    failures int not null default 0
      constraint failures_must_not_be_negative
        check(failures >= 0),
    window_start timestamp with time zone,
    locked_until timestamp with time zone,
    create_time wt_timestamp
  );
  comment on table auth_password_mfa_totp is
    'auth_password_mfa_totp is a table where each row is the TOTP factor of a password account.';

  create trigger immutable_columns before update on auth_password_mfa_totp
    for each row execute procedure immutable_columns('account_id', 'create_time');

  create trigger default_create_time_column before insert on auth_password_mfa_totp
    for each row execute procedure default_create_time();

  -- A code must never be accepted twice, so the last accepted step of a
  -- confirmed factor cannot move backwards.
  create function auth_password_mfa_totp_step_forward() returns trigger
  as $$
  begin
    if old.confirmed_time is not null and new.last_step < old.last_step then
      raise exception 'last_step of a confirmed factor cannot decrease' using errcode = '23514';
    end if;
    return new;
  end;
  $$ language plpgsql;
  comment on function auth_password_mfa_totp_step_forward is
    'auth_password_mfa_totp_step_forward stops a used TOTP step from becoming valid again.';

  create trigger auth_password_mfa_totp_step_forward before update on auth_password_mfa_totp
    for each row execute function auth_password_mfa_totp_step_forward();

  create table auth_password_mfa_recovery_code (
    account_id wt_public_id not null
      constraint auth_password_mfa_totp_fkey
        references auth_password_mfa_totp(account_id)
        on delete cascade
        on update cascade,
    code_hash bytea not null
      constraint code_hash_must_be_sha256
        check(length(code_hash) = 32),
    primary key(account_id, code_hash)
  );
  comment on table auth_password_mfa_recovery_code is
    'auth_password_mfa_recovery_code is a table where each row is the digest of an unused recovery code.';

  create table auth_password_mfa_used_challenge (
    challenge_hash bytea primary key
      constraint challenge_hash_must_be_sha256
        check(length(challenge_hash) = 32),
    account_id wt_public_id not null
      constraint auth_password_mfa_totp_fkey
        references auth_password_mfa_totp(account_id)
        on delete cascade
        on update cascade,
    expiration_time timestamp with time zone not null
  );
  comment on table auth_password_mfa_used_challenge is
    'auth_password_mfa_used_challenge is a table where each row is a login challenge that cannot be used again.';

  create index auth_password_mfa_used_challenge_account_id_idx
    on auth_password_mfa_used_challenge (account_id);
commit;
