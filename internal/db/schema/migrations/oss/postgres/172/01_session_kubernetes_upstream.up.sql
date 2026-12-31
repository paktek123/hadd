-- Copyright hadd contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- Whether the worker ends TLS for a kubernetes session and injects a
  -- credential, as the target stood when the session was authorized. Such a
  -- session is never relayed, whatever later happens to the target or to the
  -- stored credential.
  create table session_kubernetes_upstream (
    session_id wt_public_id primary key
      constraint session_fkey
        references session (public_id)
        on delete cascade
        on update cascade,
    injects_credential boolean not null
  );
  comment on table session_kubernetes_upstream is
    'session_kubernetes_upstream is the upstream settings snapshot of a kubernetes session.';

  create trigger immutable_columns before update on session_kubernetes_upstream
    for each row execute procedure immutable_columns('session_id', 'injects_credential');

  -- The snapshot is taken by the database in the statement that creates the
  -- session, so no code path can create a kubernetes session without it.
  create function insert_session_kubernetes_upstream() returns trigger
  as $$
  begin
    insert into session_kubernetes_upstream
      (session_id, injects_credential)
    select new.public_id,
           exists (select 1
                     from target_credential_source s
                    where s.target_id = t.public_id
                      and s.credential_purpose = 'injected_application')
      from target_kubernetes t
     where t.public_id = new.target_id;
    return new;
  end;
  $$ language plpgsql;

  create trigger insert_session_kubernetes_upstream after insert on session
    for each row execute procedure insert_session_kubernetes_upstream();
commit;
