-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- The TLS trust a postgres or mysql target had when a session was authorized.
  -- The session input is built from it, so editing the target does not change an
  -- authorized session. Neither value is a secret. A target without a value has
  -- null here, and its sessions are refused.
  create table session_database_upstream (
    session_id wt_public_id primary key
      constraint session_fkey
        references session (public_id)
        on delete cascade
        on update cascade,
    ca_certificate text,
    tls_server_name text
  );
  comment on table session_database_upstream is
    'session_database_upstream is the TLS trust snapshot of a postgres or mysql session.';

  create trigger immutable_columns before update on session_database_upstream
    for each row execute procedure immutable_columns('session_id', 'ca_certificate', 'tls_server_name');

  -- The snapshot is taken by the database in the statement that creates the
  -- session, so no code path can create a database session without it.
  create function insert_session_database_upstream() returns trigger
  as $$
  begin
    insert into session_database_upstream
      (session_id, ca_certificate, tls_server_name)
    select new.public_id, t.ca_certificate, t.tls_server_name
      from (select public_id, ca_certificate, tls_server_name from target_postgres
             union all
            select public_id, ca_certificate, tls_server_name from target_mysql) t
     where t.public_id = new.target_id;
    return new;
  end;
  $$ language plpgsql;

  create trigger insert_session_database_upstream after insert on session
    for each row execute procedure insert_session_database_upstream();
commit;
