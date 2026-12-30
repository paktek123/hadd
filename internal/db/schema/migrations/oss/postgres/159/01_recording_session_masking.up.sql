-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Which masking rule set a session was given. The built-in detectors of a
  -- recording apply whether or not there is one. The controller inserts a row for every rule set hash it delivers to a worker
  -- for a session of a target that records; the empty hash means it delivered
  -- no masking rule set. Triggers copy the rows to the recording record, which
  -- outlives the session.
  create table session_masking_delivery (
    session_id wt_public_id not null
      constraint session_fkey
        references session(public_id)
        on delete cascade
        on update cascade,
    set_hash text not null
      constraint set_hash_must_be_empty_or_sha256
        check(set_hash ~ '^([0-9a-f]{64})?$'),
    create_time wt_timestamp,
    primary key (session_id, set_hash)
  );
  comment on table session_masking_delivery is
    'session_masking_delivery is a table where each row is a masking rule set hash delivered to a worker for a session.';

  create trigger immutable_columns before update on session_masking_delivery
    for each row execute procedure immutable_columns('session_id', 'set_hash', 'create_time');

  create trigger default_create_time_column before insert on session_masking_delivery
    for each row execute procedure default_create_time();

  -- A recording with no row here has an unknown rule set, not none. A rule set
  -- applied if a row has a non-empty hash, and was also missing for part of the
  -- session if a row has the empty one.
  create table recording_session_masking (
    recording_id wt_public_id not null
      constraint recording_session_fkey
        references recording_session(public_id)
        on delete cascade
        on update cascade,
    set_hash text not null
      constraint set_hash_must_be_empty_or_sha256
        check(set_hash ~ '^([0-9a-f]{64})?$'),
    primary key (recording_id, set_hash)
  );
  comment on table recording_session_masking is
    'recording_session_masking is a table where each row is a masking rule set hash of the session of a recording.';

  create trigger immutable_columns before update on recording_session_masking
    for each row execute procedure immutable_columns('recording_id', 'set_hash');

  -- Both triggers lock the session, so that a delivery and a registration that
  -- run at the same time can not each miss the other's row.
  create function copy_session_masking_to_new_recording() returns trigger
  as $$
  begin
    perform 1 from session where public_id = new.session_id for no key update;
    insert into recording_session_masking (recording_id, set_hash)
    select new.public_id, set_hash
      from session_masking_delivery
     where session_id = new.session_id
    on conflict do nothing;
    return null;
  end;
  $$ language plpgsql;

  create trigger copy_session_masking after insert on recording_session
    for each row execute procedure copy_session_masking_to_new_recording();

  create function copy_new_session_masking_to_recording() returns trigger
  as $$
  begin
    perform 1 from session where public_id = new.session_id for no key update;
    insert into recording_session_masking (recording_id, set_hash)
    select public_id, new.set_hash
      from recording_session
     where session_id = new.session_id
    on conflict do nothing;
    return null;
  end;
  $$ language plpgsql;

  create trigger copy_to_recording after insert on session_masking_delivery
    for each row execute procedure copy_new_session_masking_to_recording();
commit;
