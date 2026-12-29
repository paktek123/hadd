-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;

  -- No API sets this yet: it is accepted once a moderator can attach before the
  -- first connection and the worker ends connections when the last one leaves.
  create table target_moderation_requirement (
    target_id wt_public_id primary key
      constraint target_fkey
        references target (public_id)
        on delete cascade
        on update cascade,
    create_time wt_timestamp
  );
  comment on table target_moderation_requirement is
    'target_moderation_requirement holds the targets whose sessions need an attached moderator.';

  create trigger default_create_time_column before insert on target_moderation_requirement
    for each row execute procedure default_create_time();
  create trigger immutable_columns before update on target_moderation_requirement
    for each row execute procedure immutable_columns('target_id', 'create_time');

  create table session_moderation (
    session_id wt_public_id primary key
      constraint session_fkey
        references session (public_id)
        on delete cascade
        on update cascade,
    -- The one worker of the session, chosen when the session is authorized, so
    -- that a moderator and the user meet on it.
    worker_id wt_public_id
      constraint server_worker_fkey
        references server_worker (public_id)
        on delete set null
        on update cascade,
    -- A moderator counts as attached until then.
    moderator_until timestamp with time zone
  );
  comment on table session_moderation is
    'session_moderation holds the sessions that need an attached moderator for every connection.';

  -- The requirement is copied when the session is made, so that changing or
  -- deleting the target does not lift it from a session.
  create function snapshot_moderation_requirement() returns trigger
  as $$
  begin
    insert into session_moderation (session_id)
    select new.public_id
      from target_moderation_requirement r
     where r.target_id = new.target_id;
    return new;
  end;
  $$ language plpgsql;

  create trigger snapshot_moderation_requirement after insert on session
    for each row execute procedure snapshot_moderation_requirement();

  -- Checked here so that no way of making a connection goes round it.
  create function require_attached_moderator() returns trigger
  as $$
  begin
    if exists (
      select 1
        from session_moderation m
       where m.session_id = new.session_id
         and (m.worker_id is distinct from new.worker_id
              or m.moderator_until is null
              or m.moderator_until <= now())
    ) then
      raise exception 'session % needs an attached moderator', new.session_id
        using errcode = 'check_violation';
    end if;
    return new;
  end;
  $$ language plpgsql;

  create trigger require_attached_moderator before insert on session_connection
    for each row execute procedure require_attached_moderator();

commit;
