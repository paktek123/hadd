-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;

  create table session_observation_token (
    token_hash bytea primary key
      constraint token_hash_is_sha256
        check (octet_length(token_hash) = 32),
    session_id wt_public_id not null
      constraint session_fkey
        references session (public_id)
        on delete cascade
        on update cascade,
    user_id wt_user_id not null
      constraint iam_user_fkey
        references iam_user (public_id)
        on delete cascade
        on update cascade,
    auth_token_id wt_public_id not null
      constraint auth_token_fkey
        references auth_token (public_id)
        on delete cascade
        on update cascade,
    create_time timestamp with time zone not null default current_timestamp,
    first_used_time timestamp with time zone,
    expiration_time timestamp with time zone not null
      constraint expiration_after_creation
        check (expiration_time > create_time)
  );
  comment on table session_observation_token is
    'session_observation_token holds the tokens that let a user watch one live session. '
    'Only the SHA-256 hash of a token is stored.';

  create index session_observation_token_session_id_ix on session_observation_token (session_id);
  create index session_observation_token_expiration_time_ix on session_observation_token (expiration_time);

commit;
