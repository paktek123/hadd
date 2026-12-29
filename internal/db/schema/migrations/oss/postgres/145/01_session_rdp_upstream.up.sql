-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- The public CA bundle that verifies the RDP server and the DNS name its
  -- certificate must carry (docs/rfc/rdp-injection-recording.md). Nothing sets
  -- them yet: there is no API, CLI or repository field. The checks match those
  -- of the other target types.
  alter table target_rdp
    add column ca_certificate text null
      constraint ca_certificate_size_limit
      check(octet_length(ca_certificate) <= 65536),
    add column tls_server_name text null
      constraint tls_server_name_length_limit
      check(char_length(tls_server_name) <= 253),
    add constraint tls_server_name_no_whitespace
      check(tls_server_name !~ '\s');

  comment on column target_rdp.ca_certificate is
    'ca_certificate is the PEM bundle of public CA certificates that verifies the RDP server. It never holds a private key.';
  comment on column target_rdp.tls_server_name is
    'tls_server_name is the DNS name the RDP server certificate must be valid for.';

  -- The history table mirrors the columns so that changes are recorded.
  alter table target_rdp_hst
    add column ca_certificate text null,
    add column tls_server_name text null;

  -- The TLS trust an rdp target had when a session was authorized, and whether
  -- it injected a credential then. The session input is built from it, so
  -- editing the target does not change an authorized session. None of the
  -- values is a secret.
  create table session_rdp_upstream (
    session_id wt_public_id primary key
      constraint session_fkey
        references session (public_id)
        on delete cascade
        on update cascade,
    ca_certificate text,
    tls_server_name text,
    injects_credential boolean not null
  );
  comment on table session_rdp_upstream is
    'session_rdp_upstream is the upstream settings snapshot of an rdp session.';

  create trigger immutable_columns before update on session_rdp_upstream
    for each row execute procedure immutable_columns('session_id', 'ca_certificate', 'tls_server_name', 'injects_credential');

  -- The snapshot is taken by the database in the statement that creates the
  -- session, so no code path can create an rdp session without it.
  create function insert_session_rdp_upstream() returns trigger
  as $$
  begin
    insert into session_rdp_upstream
      (session_id, ca_certificate, tls_server_name, injects_credential)
    select new.public_id, t.ca_certificate, t.tls_server_name,
           exists (select 1
                     from target_credential_source s
                    where s.target_id = t.public_id
                      and s.credential_purpose = 'injected_application')
      from target_rdp t
     where t.public_id = new.target_id;
    return new;
  end;
  $$ language plpgsql;

  create trigger insert_session_rdp_upstream after insert on session
    for each row execute procedure insert_session_rdp_upstream();
commit;
