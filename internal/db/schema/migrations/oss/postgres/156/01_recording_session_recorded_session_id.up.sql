-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;

  -- session_id is set to null when the session is deleted. The objects of a
  -- recording are stored under the session id, so it is kept here as well.
  alter table recording_session add column recorded_session_id wt_public_id null;

  alter table recording_session
    add constraint recording_session_recorded_session_id_uq unique (recorded_session_id);

  comment on column recording_session.recorded_session_id is
    'The id of the recorded session. It is kept when the session is deleted.';

  update recording_session set recorded_session_id = session_id where session_id is not null;

  create function set_recorded_session_id() returns trigger
  as $$
  begin
    new.recorded_session_id = new.session_id;
    return new;
  end;
  $$ language plpgsql;
  comment on function set_recorded_session_id is
    'set_recorded_session_id is a before insert trigger for the recording_session table.';

  create trigger set_recorded_session_id before insert on recording_session
    for each row execute procedure set_recorded_session_id();

  create trigger immutable_recorded_session_id before update on recording_session
    for each row execute procedure immutable_columns('recorded_session_id');

commit;
