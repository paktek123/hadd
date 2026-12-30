-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;

  -- Step-up (epic #50): a target can require that the auth token was issued
  -- with a second factor, not longer ago than the target allows.
  create table target_mfa_requirement (
    target_id wt_public_id primary key
      constraint target_fkey
        references target (public_id)
        on delete cascade
        on update cascade,
    max_age_seconds int not null
      constraint max_age_seconds_must_be_at_most_12_hours
        check(max_age_seconds between 1 and 43200),
    create_time wt_timestamp
  );
  comment on table target_mfa_requirement is
    'target_mfa_requirement holds the targets that need a recent second factor before a session is authorized.';

  create trigger default_create_time_column before insert on target_mfa_requirement
    for each row execute procedure default_create_time();
  create trigger immutable_columns before update on target_mfa_requirement
    for each row execute procedure immutable_columns('target_id', 'create_time');

  create table auth_token_second_factor (
    token_id wt_public_id primary key
      constraint auth_token_fkey
        references auth_token (public_id)
        on delete cascade
        on update cascade,
    -- when the second factor was verified
    create_time wt_timestamp
  );
  comment on table auth_token_second_factor is
    'auth_token_second_factor holds the auth tokens that were issued after a second factor was verified, and when.';

  create trigger default_create_time_column before insert on auth_token_second_factor
    for each row execute procedure default_create_time();
  -- A verification can never be made to look newer.
  create trigger immutable_columns before update on auth_token_second_factor
    for each row execute procedure immutable_columns('token_id', 'create_time');

commit;
