-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- How an http target reached its application when the session was authorized:
  -- the scheme, the TLS trust and whether a credential is injected. The session
  -- input is built from it, so editing the target does not change an authorized
  -- session. None of the values is a secret.
  create table session_http_upstream (
    session_id wt_public_id primary key
      constraint session_fkey
        references session (public_id)
        on delete cascade
        on update cascade,
    upstream_scheme text not null,
    ca_certificate text,
    tls_server_name text,
    injects_credential boolean not null
  );
  comment on table session_http_upstream is
    'session_http_upstream is the upstream settings snapshot of an http session.';

  create trigger immutable_columns before update on session_http_upstream
    for each row execute procedure immutable_columns('session_id', 'upstream_scheme', 'ca_certificate', 'tls_server_name', 'injects_credential');

  -- The snapshot is taken by the database in the statement that creates the
  -- session, so no code path can create an http session without it.
  create function insert_session_http_upstream() returns trigger
  as $$
  begin
    insert into session_http_upstream
      (session_id, upstream_scheme, ca_certificate, tls_server_name, injects_credential)
    select new.public_id, t.upstream_scheme, t.ca_certificate, t.tls_server_name,
           exists (select 1
                     from target_credential_source s
                    where s.target_id = t.public_id
                      and s.credential_purpose = 'injected_application')
      from target_http t
     where t.public_id = new.target_id;
    return new;
  end;
  $$ language plpgsql;

  create trigger insert_session_http_upstream after insert on session
    for each row execute procedure insert_session_http_upstream();
commit;
